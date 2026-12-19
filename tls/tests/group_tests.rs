//! The key exchange groups: x25519 against RFC 8448 Section 3's key pairs and through the
//! key schedule to that trace's handshake keys, secp256r1 against Section 5's,
//! X25519MLKEM768 against `bouncycastle_hybrid`'s KEM, every group client to server
//! through the typed and the run-time forms, and what each refuses with its alert. The
//! Wycheproof ECDH point files supply secp256r1's and secp384r1's secrets and invalid
//! shares, and its ML-KEM files the three ML-KEM groups' shares and secrets and the
//! encapsulation keys and ciphertexts they refuse.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_core_test_framework::test_data_loaders::{Value, wycheproof_json};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::curve::Curve;
use bouncycastle_hybrid::x25519mlkem768::{X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey};
use bouncycastle_pqc::mlkem::{MLKEM512PublicKey, MLKEM768PublicKey, MLKEM1024PublicKey};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::codepoint::NamedGroup;
use bouncycastle_tls::group::{
    AnyClientKeyShare, ClientKeyShare, CurveSM2, DEFAULT_KEY_SHARES, DEFAULT_SUPPORTED_GROUPS,
    ECCDH, Group, MAX_CLIENT_SHARE_LEN, MAX_SERVER_SHARE_LEN, MAX_SHARED_SECRET_LEN, MLKEM512,
    MLKEM768, MLKEM1024, P256, P384, SharedSecret, SupportedGroup, X25519, X25519MLKEM768,
    any_server_share_out, is_supported, server_share_out,
};
use bouncycastle_tls::hazmat::key_schedule::EarlySecret;

/// RFC 8448 Section 3, "{client} create an ephemeral x25519 key pair": the private key.
const CLIENT_PRIVATE: &str = "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";
/// And its public key, the `key_exchange` of the trace's ClientHello.
const CLIENT_PUBLIC: &str = "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c";
/// "{server} create an ephemeral x25519 key pair": the private key.
const SERVER_PRIVATE: &str = "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e";
/// And its public key, the `key_exchange` of the trace's ServerHello.
const SERVER_PUBLIC: &str = "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f";
/// The IKM of `extract secret "handshake"`.
const SHARED_SECRET: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";
/// The hash of `derive secret "tls13 c hs traffic"`, the transcript to the ServerHello.
const C_HS_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";
/// The key of "{client} derive write traffic keys for handshake data".
const C_HS_KEY: &str = "dbfaa693d1762c5b666af5d950258d01";

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

/// An RNG whose 32-octet draws are `seed`: X25519's key generation takes the 32 octets it
/// draws as the private key (RFC 7748 Section 6.1).
fn fixed(seed: &str) -> FixedSeedRNG<Vec<u8>> {
    FixedSeedRNG::new(h(seed))
}

/// A seed whose consecutive draws differ, as long as any group here draws.
fn counting(tweak: u8) -> FixedSeedRNG<[u8; 512]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        (((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8) ^ tweak
    }))
}

/// An RNG from which a secp key generation takes the private key `d`: the draw is
/// [`Curve::EXTRA_BITS_DRAW_LEN`] octets `c`, big-endian, and the key is
/// `(c mod (n - 1)) + 1` (FIPS 186-5 Appendix A.2.1), so `c = d - 1` gives `d`.
fn keyed<C: Curve>(d: &[u8]) -> FixedSeedRNG<Vec<u8>> {
    let first = d.iter().position(|b| *b != 0).expect("a private key is not zero");
    let mut c = vec![0u8; C::EXTRA_BITS_DRAW_LEN];
    let at = c.len() - (d.len() - first);
    c[at..].copy_from_slice(&d[first..]);
    for octet in c.iter_mut().rev() {
        let (less, borrow) = octet.overflowing_sub(1);
        *octet = less;
        if !borrow {
            break;
        }
    }
    FixedSeedRNG::new(c)
}

fn alert(error: TLSError) -> Option<AlertDescription> {
    error.alert()
}

const ILLEGAL: Option<AlertDescription> = Some(AlertDescription::IllegalParameter);
const INTERNAL: Option<AlertDescription> = Some(AlertDescription::InternalError);

/// The type a group's secret carries: its algorithm's. ML-KEM's K is uniform, and is
/// typed so; a Diffie-Hellman secret, and the hybrid's with one in it, is a shared secret.
fn secret_type(group: NamedGroup) -> KeyType {
    match group {
        NamedGroup::MLKEM512 | NamedGroup::MLKEM768 | NamedGroup::MLKEM1024 => {
            KeyType::CryptographicRandom
        }
        _ => KeyType::SharedSecret,
    }
}

/// A client share and a server share that agree, for `group`.
fn exchange(group: SupportedGroup) -> (AnyClientKeyShare, Vec<u8>, Vec<u8>) {
    let mut rng = DefaultRNG::default();
    let client = AnyClientKeyShare::generate(group, &mut rng).unwrap();
    let mut client_share = vec![0u8; group.client_share_len()];
    client.share_out(&mut client_share).unwrap();
    let mut server_share = vec![0u8; group.server_share_len()];
    let mut secret = SharedSecret::new();
    any_server_share_out(group, &mut rng, &client_share, &mut server_share, &mut secret).unwrap();
    (client, client_share, server_share)
}

/*** x25519 against RFC 8448 ***/

#[test]
fn x25519_gives_the_traces_shares_and_secret() {
    let client = ClientKeyShare::<X25519>::generate(&mut fixed(CLIENT_PRIVATE)).unwrap();
    let mut client_share = [0u8; 32];
    assert_eq!(client.share_out(&mut client_share), Ok(32));
    assert_eq!(client_share.to_vec(), h(CLIENT_PUBLIC));

    let mut server_share = [0u8; 32];
    let mut server_secret = KeyMaterial::<32>::new();
    assert_eq!(
        server_share_out::<X25519>(
            &mut fixed(SERVER_PRIVATE),
            &client_share,
            &mut server_share,
            &mut server_secret,
        ),
        Ok(32)
    );
    assert_eq!(server_share.to_vec(), h(SERVER_PUBLIC));
    assert_eq!(server_secret.ref_to_bytes(), h(SHARED_SECRET));

    let mut client_secret = KeyMaterial::<32>::new();
    assert_eq!(client.shared_secret_out(&server_share, &mut client_secret), Ok(32));
    assert_eq!(client_secret.ref_to_bytes(), h(SHARED_SECRET));
    assert_eq!(client_secret.key_type(), KeyType::SharedSecret);
    assert_eq!(client_secret.security_strength(), SecurityStrength::_128bit);
}

/// The secret the group gives, as it is, is what the key schedule takes: the trace's
/// client handshake traffic key comes of it.
#[test]
fn x25519s_secret_gives_the_traces_handshake_key() {
    let client =
        AnyClientKeyShare::generate(SupportedGroup::X25519, &mut fixed(CLIENT_PRIVATE)).unwrap();
    let mut secret = SharedSecret::new();
    assert_eq!(
        client.shared_secret_out(NamedGroup::X25519, &h(SERVER_PUBLIC), &mut secret),
        Ok(32)
    );
    assert_eq!(secret.key_len(), 32);

    let handshake =
        EarlySecret::<SHA256>::without_psk().unwrap().into_handshake_secret(&secret).unwrap();
    assert_eq!(handshake.security_strength(), SecurityStrength::_128bit);
    let traffic = handshake.client_traffic_secret(&h(C_HS_HASH)).unwrap();
    let key = traffic.key::<16>().unwrap();
    assert_eq!(key.ref_to_bytes(), h(C_HS_KEY));
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);
}

/*** secp256r1 against RFC 8448 ***/

/// RFC 8448 Section 5, "HelloRetryRequest": the client's P-256 key pair of the second
/// flight, the server's, and the IKM of `extract secret "handshake"`.
const P256_CLIENT_PRIVATE: &str =
    "ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39";
const P256_CLIENT_PUBLIC: &str = concat!(
    "04a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f01",
    "51812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e80657",
    "80",
);
const P256_SERVER_PRIVATE: &str =
    "8c510601f9765bfb8ed693449a48989859b5cfa879cb9f5443c41c5ff10634ed";
const P256_SERVER_PUBLIC: &str = concat!(
    "04583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd8",
    "5b4c8de6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad",
    "7d",
);
const P256_SHARED_SECRET: &str = "c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4";

#[test]
fn secp256r1_gives_the_traces_shares_and_secret() {
    let client =
        ClientKeyShare::<ECCDH<P256>>::generate(&mut keyed::<P256>(&h(P256_CLIENT_PRIVATE)))
            .unwrap();
    let mut client_share = [0u8; 65];
    assert_eq!(client.share_out(&mut client_share), Ok(65));
    assert_eq!(client_share.to_vec(), h(P256_CLIENT_PUBLIC));

    let mut server_share = [0u8; 65];
    let mut server_secret = KeyMaterial::<32>::new();
    assert_eq!(
        server_share_out::<ECCDH<P256>>(
            &mut keyed::<P256>(&h(P256_SERVER_PRIVATE)),
            &client_share,
            &mut server_share,
            &mut server_secret,
        ),
        Ok(65)
    );
    assert_eq!(server_share.to_vec(), h(P256_SERVER_PUBLIC));
    assert_eq!(server_secret.ref_to_bytes(), h(P256_SHARED_SECRET));

    let mut client_secret = KeyMaterial::<32>::new();
    assert_eq!(client.shared_secret_out(&server_share, &mut client_secret), Ok(32));
    assert_eq!(client_secret.ref_to_bytes(), h(P256_SHARED_SECRET));
    for secret in [&client_secret, &server_secret] {
        assert_eq!(secret.key_type(), KeyType::SharedSecret);
        assert_eq!(secret.security_strength(), SecurityStrength::_128bit);
    }
}

/// Every group there is: [`SupportedGroup::ALL`] and, after the classical ones, the one
/// group of RFC 8998's profile.
const EVERY_GROUP: [SupportedGroup; 8] = {
    let all = SupportedGroup::ALL;
    [all[0], all[1], all[2], all[3], SupportedGroup::CurveSM2, all[4], all[5], all[6]]
};

/*** curveSM2 against OpenSSL's and bc-java's ECDH ***/

/// `d_A`, `Q_A` as `x`, `y`, `d_B`, `Q_B` as `x`, `y`, and `Z`: the agreements of
/// `crypto/ec/tests/eccdh_curvesm2_vectors_tests.rs`, which says where they are from. RFC
/// 8998 has no vector for its key exchange.
const SM2_AGREEMENTS: [[&str; 7]; 9] = [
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

/// `(0, sqrt b)` on the SM2 curve, a valid point, from the same file.
const SM2_ZERO_X_POINT: &str = "040000000000000000000000000000000000000000000000000000000000000000fd4511e81736a60f07e88a83d6cf5a167fae6d1a9c9330e76e232e00f5cdc154";

/// A valid curveSM2 share that gives the all-zero secret, the point with x = 0 against the
/// private key 1, is this side's failure in both roles, as it is over the NIST curves.
#[test]
fn a_curvesm2_share_that_gives_the_zero_secret_is_this_sides_failure() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let peer = h(SM2_ZERO_X_POINT);
    let zero = TLSError::KeyExchange("the exchange gave an all-zero shared secret");

    let client = ClientKeyShare::<ECCDH<CurveSM2>>::generate(&mut keyed::<CurveSM2>(&one)).unwrap();
    let mut secret = KeyMaterial::<32>::new();
    let refused = client.shared_secret_out(&peer, &mut secret).unwrap_err();
    assert_eq!((refused, alert(refused)), (zero, INTERNAL));
    assert_eq!(secret.key_type(), KeyType::Zeroized);

    let mut share = [0xFFu8; 65];
    let refused = server_share_out::<ECCDH<CurveSM2>>(
        &mut keyed::<CurveSM2>(&one),
        &peer,
        &mut share,
        &mut secret,
    )
    .unwrap_err();
    assert_eq!((refused, alert(refused)), (zero, INTERNAL));
    assert_eq!((share, secret.key_type()), ([0u8; 65], KeyType::Zeroized));
}

/// curveSM2 is ECDH with the x-coordinate as the secret, at 128 bits, and its shares are
/// the uncompressed points: with `d_A` the client's key and `d_B` the server's, each
/// side's share is the other vector's point and both secrets are `Z`.
#[test]
fn curvesm2_gives_the_vectors_shares_and_secret() {
    assert_eq!(<ECCDH<CurveSM2>>::NAMED_GROUP, NamedGroup(41));
    for [d_a, x_a, y_a, d_b, x_b, y_b, z] in SM2_AGREEMENTS {
        let client =
            ClientKeyShare::<ECCDH<CurveSM2>>::generate(&mut keyed::<CurveSM2>(&h(d_a))).unwrap();
        let mut client_share = [0u8; 65];
        assert_eq!(client.share_out(&mut client_share), Ok(65));
        assert_eq!(client_share.to_vec(), h(&format!("04{x_a}{y_a}")));

        let mut server_share = [0u8; 65];
        let mut server_secret = KeyMaterial::<32>::new();
        assert_eq!(
            server_share_out::<ECCDH<CurveSM2>>(
                &mut keyed::<CurveSM2>(&h(d_b)),
                &client_share,
                &mut server_share,
                &mut server_secret,
            ),
            Ok(65)
        );
        assert_eq!(server_share.to_vec(), h(&format!("04{x_b}{y_b}")));
        assert_eq!(server_secret.ref_to_bytes(), h(z));

        let mut client_secret = KeyMaterial::<32>::new();
        assert_eq!(client.shared_secret_out(&server_share, &mut client_secret), Ok(32));
        assert_eq!(client_secret.ref_to_bytes(), h(z));
        for secret in [&client_secret, &server_secret] {
            assert_eq!(secret.key_type(), KeyType::SharedSecret);
            assert_eq!(secret.security_strength(), SecurityStrength::_128bit);
        }
    }
}

/*** secp256r1 and secp384r1 against Wycheproof ***/

/// Wycheproof's valid ECDH vectors, the vector's private key as the client's and as the
/// server's against its public point as the peer's share: the secret is `shared` at the
/// field's length, leading zeros kept (RFC 9846 Section 7.4.2), typed and labelled as the
/// group's. The one vector whose secret is all zero is this side's failure, in both
/// forms and on both sides, with the outputs left cleared.
fn wycheproof_secrets<C: Curve, G: Group>(
    file: &str,
    group: SupportedGroup,
    tests: u64,
    valid_expected: usize,
) where
    G::Secret: Default,
{
    assert_eq!(group.named_group(), G::NAMED_GROUP);
    let doc = wycheproof_json(file);
    assert_eq!(doc["numberOfTests"].as_u64().unwrap(), tests, "{file}");
    let (mut valid, mut leading_zero, mut all_zero) = (0, 0, Vec::new());
    for test in doc["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap())
        .filter(|test| test["result"] == "valid")
    {
        let id = test["tcId"].as_u64().unwrap();
        // The private key is a hex integer, with a sign octet or without leading zeros.
        let private = test["private"].as_str().unwrap();
        let d = h(&if private.len() % 2 == 1 { format!("0{private}") } else { private.into() });
        let peer = h(test["public"].as_str().unwrap());
        let shared = h(test["shared"].as_str().unwrap());
        valid += 1;

        let client = ClientKeyShare::<G>::generate(&mut keyed::<C>(&d)).unwrap();
        let mut secret = G::Secret::default();
        let agreed = client.shared_secret_out(&peer, &mut secret);
        let mut server_share = [0xFFu8; MAX_SERVER_SHARE_LEN];
        let mut server_secret = G::Secret::default();
        let responded = server_share_out::<G>(
            &mut keyed::<C>(&d),
            &peer,
            &mut server_share,
            &mut server_secret,
        );

        if shared.iter().all(|b| *b == 0) {
            all_zero.push(id);
            let run_time = AnyClientKeyShare::generate(group, &mut keyed::<C>(&d)).unwrap();
            let mut wide = SharedSecret::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
            let refusals = [
                agreed.unwrap_err(),
                responded.unwrap_err(),
                run_time.shared_secret_out(group.named_group(), &peer, &mut wide).unwrap_err(),
                any_server_share_out(
                    group,
                    &mut keyed::<C>(&d),
                    &peer,
                    &mut server_share,
                    &mut wide,
                )
                .unwrap_err(),
            ];
            for refused in refusals {
                assert_eq!(
                    refused,
                    TLSError::KeyExchange("the exchange gave an all-zero shared secret"),
                    "{file} tcId {id}"
                );
                assert_eq!(alert(refused), INTERNAL);
            }
            assert_eq!(server_share, [0u8; MAX_SERVER_SHARE_LEN], "{file} tcId {id}");
            assert_eq!(secret.key_type(), KeyType::Zeroized);
            assert_eq!(server_secret.key_type(), KeyType::Zeroized);
            assert_eq!(wide.key_type(), KeyType::Zeroized);
            continue;
        }

        assert_eq!(agreed, Ok(G::SHARED_SECRET_LEN), "{file} tcId {id}");
        assert_eq!(responded, Ok(G::SERVER_SHARE_LEN), "{file} tcId {id}");
        for secret in [&secret, &server_secret] {
            assert_eq!(secret.ref_to_bytes(), shared, "{file} tcId {id}");
            assert_eq!(secret.key_type(), KeyType::SharedSecret, "{file} tcId {id}");
            assert_eq!(secret.security_strength(), G::SECURITY_STRENGTH, "{file} tcId {id}");
        }
        leading_zero += usize::from(shared[0] == 0);
    }
    assert_eq!(valid, valid_expected, "{file}");
    assert!(leading_zero > 0, "{file}: no secret with a leading zero octet");
    // "edge case for shared secret": x = 0.
    assert_eq!(all_zero, [3], "{file}");
}

#[test]
fn secp256r1_and_secp384r1_give_wycheproofs_secrets() {
    wycheproof_secrets::<P256, ECCDH<P256>>(
        "ecdh_secp256r1_ecpoint_test.json",
        SupportedGroup::Secp256r1,
        355,
        330,
    );
    wycheproof_secrets::<P384, ECCDH<P384>>(
        "ecdh_secp384r1_ecpoint_test.json",
        SupportedGroup::Secp384r1,
        790,
        771,
    );
}

/*** Every group, client to server ***/

fn typed_round_trip<G: Group>()
where
    G::Secret: Default,
{
    let mut rng = DefaultRNG::default();
    let client = ClientKeyShare::<G>::generate(&mut rng).unwrap();
    assert_eq!(format!("{client:?}"), format!("ClientKeyShare({:#06x})", G::NAMED_GROUP.0));

    // The buffers are longer than the shares: only the front is written.
    let mut client_share = [0xFFu8; MAX_CLIENT_SHARE_LEN + 1];
    assert_eq!(client.share_out(&mut client_share), Ok(G::CLIENT_SHARE_LEN));
    assert!(client_share[G::CLIENT_SHARE_LEN..].iter().all(|b| *b == 0));
    let client_share = &client_share[..G::CLIENT_SHARE_LEN];

    let mut server_share = [0xFFu8; MAX_SERVER_SHARE_LEN + 1];
    let mut server_secret = G::Secret::default();
    assert_eq!(
        server_share_out::<G>(&mut rng, client_share, &mut server_share, &mut server_secret),
        Ok(G::SERVER_SHARE_LEN)
    );
    assert!(server_share[G::SERVER_SHARE_LEN..].iter().all(|b| *b == 0));

    let mut client_secret = G::Secret::default();
    assert_eq!(
        client.shared_secret_out(&server_share[..G::SERVER_SHARE_LEN], &mut client_secret),
        Ok(G::SHARED_SECRET_LEN)
    );
    assert_eq!(client_secret.ref_to_bytes(), server_secret.ref_to_bytes());
    for secret in [&client_secret, &server_secret] {
        assert_eq!(secret.key_len(), G::SHARED_SECRET_LEN);
        assert_eq!(secret.capacity(), G::SHARED_SECRET_LEN);
        assert_eq!(secret.key_type(), secret_type(G::NAMED_GROUP));
        assert_eq!(secret.security_strength(), G::SECURITY_STRENGTH);
    }

    // A second server, and so another share and another secret.
    let again = ClientKeyShare::<G>::generate(&mut rng).unwrap();
    let mut other_share = [0u8; MAX_CLIENT_SHARE_LEN];
    again.share_out(&mut other_share).unwrap();
    assert_ne!(&other_share[..G::CLIENT_SHARE_LEN], client_share);
}

#[test]
fn every_group_agrees_through_the_typed_forms() {
    typed_round_trip::<X25519MLKEM768>();
    typed_round_trip::<X25519>();
    typed_round_trip::<ECCDH<P256>>();
    typed_round_trip::<ECCDH<P384>>();
    typed_round_trip::<ECCDH<CurveSM2>>();
    typed_round_trip::<MLKEM512>();
    typed_round_trip::<MLKEM768>();
    typed_round_trip::<MLKEM1024>();
}

/// The handshake secret's strength over `H`, from `secret`.
fn handshake_strength<H: HKDFParams>(secret: &SharedSecret) -> SecurityStrength {
    EarlySecret::<H>::without_psk()
        .unwrap()
        .into_handshake_secret(secret)
        .unwrap()
        .security_strength()
}

#[test]
fn every_group_agrees_at_run_time_and_feeds_the_key_schedule() {
    let expected = [
        (SupportedGroup::X25519MLKEM768, 64, SecurityStrength::_128bit),
        (SupportedGroup::X25519, 32, SecurityStrength::_128bit),
        (SupportedGroup::Secp256r1, 32, SecurityStrength::_128bit),
        (SupportedGroup::Secp384r1, 48, SecurityStrength::_192bit),
        (SupportedGroup::CurveSM2, 32, SecurityStrength::_128bit),
        (SupportedGroup::MLKEM512, 32, SecurityStrength::_128bit),
        (SupportedGroup::MLKEM768, 32, SecurityStrength::_192bit),
        (SupportedGroup::MLKEM1024, 32, SecurityStrength::_256bit),
    ];
    assert_eq!(expected.map(|(group, _, _)| group), EVERY_GROUP);
    for (group, secret_len, strength) in expected {
        let mut rng = DefaultRNG::default();
        let client = AnyClientKeyShare::generate(group, &mut rng).unwrap();
        assert_eq!(client.group(), group);
        assert_eq!(
            format!("{client:?}"),
            format!("AnyClientKeyShare({:#06x})", group.named_group().0)
        );
        let mut client_share = [0u8; MAX_CLIENT_SHARE_LEN];
        let n = client.share_out(&mut client_share).unwrap();
        assert_eq!(n, group.client_share_len());

        let mut server_share = [0u8; MAX_SERVER_SHARE_LEN];
        let mut server_secret = SharedSecret::new();
        let m = any_server_share_out(
            group,
            &mut rng,
            &client_share[..n],
            &mut server_share,
            &mut server_secret,
        )
        .unwrap();
        assert_eq!(m, group.server_share_len());

        let mut client_secret = SharedSecret::new();
        assert_eq!(
            client.shared_secret_out(group.named_group(), &server_share[..m], &mut client_secret),
            Ok(secret_len)
        );
        assert_eq!(group.shared_secret_len(), secret_len);
        assert_eq!(group.security_strength(), strength);
        assert_eq!(client_secret.ref_to_bytes(), server_secret.ref_to_bytes());
        for secret in [&client_secret, &server_secret] {
            assert_eq!(secret.key_len(), secret_len, "{group:?}");
            assert_eq!(secret.key_type(), secret_type(group.named_group()), "{group:?}");
            assert_eq!(secret.security_strength(), strength, "{group:?}");
        }

        // The schedule carries the exchange's strength, capped by the hash's: SHA-384's
        // 192 bits hold ML-KEM-1024's 256 to 192, and leave ML-KEM-512's 128 as they are.
        assert_eq!(handshake_strength::<SHA256>(&client_secret), SecurityStrength::_128bit);
        let capped =
            if strength > SecurityStrength::_192bit { SecurityStrength::_192bit } else { strength };
        assert_eq!(handshake_strength::<SHA384>(&client_secret), capped, "{group:?}");
    }
}

/// A typed client against a run-time server, and a run-time client against a typed
/// server: the two forms are one exchange.
fn forms_interoperate<G: Group>(group: SupportedGroup)
where
    G::Secret: Default,
{
    let mut rng = DefaultRNG::default();
    let typed = ClientKeyShare::<G>::generate(&mut rng).unwrap();
    let run_time = AnyClientKeyShare::generate(group, &mut rng).unwrap();
    let mut typed_share = [0u8; MAX_CLIENT_SHARE_LEN];
    let mut run_time_share = [0u8; MAX_CLIENT_SHARE_LEN];
    let n = typed.share_out(&mut typed_share).unwrap();
    assert_eq!(run_time.share_out(&mut run_time_share), Ok(n));

    let mut server_share = [0u8; MAX_SERVER_SHARE_LEN];
    let mut wide = SharedSecret::new();
    let m = any_server_share_out(group, &mut rng, &typed_share[..n], &mut server_share, &mut wide)
        .unwrap();
    let mut secret = G::Secret::default();
    typed.shared_secret_out(&server_share[..m], &mut secret).unwrap();
    assert_eq!(secret.ref_to_bytes(), wide.ref_to_bytes());
    assert_eq!(secret.security_strength(), wide.security_strength());

    let mut secret = G::Secret::default();
    server_share_out::<G>(&mut rng, &run_time_share[..n], &mut server_share, &mut secret).unwrap();
    run_time.shared_secret_out(G::NAMED_GROUP, &server_share[..m], &mut wide).unwrap();
    assert_eq!(secret.ref_to_bytes(), wide.ref_to_bytes());
    assert_eq!(secret.key_type(), wide.key_type());
    assert_eq!(secret.security_strength(), wide.security_strength());
}

#[test]
fn the_typed_and_run_time_forms_are_one_exchange() {
    forms_interoperate::<X25519MLKEM768>(SupportedGroup::X25519MLKEM768);
    forms_interoperate::<X25519>(SupportedGroup::X25519);
    forms_interoperate::<ECCDH<P256>>(SupportedGroup::Secp256r1);
    forms_interoperate::<ECCDH<P384>>(SupportedGroup::Secp384r1);
    forms_interoperate::<ECCDH<CurveSM2>>(SupportedGroup::CurveSM2);
    forms_interoperate::<MLKEM512>(SupportedGroup::MLKEM512);
    forms_interoperate::<MLKEM768>(SupportedGroup::MLKEM768);
    forms_interoperate::<MLKEM1024>(SupportedGroup::MLKEM1024);
}

/// RFC 9846 Section 4.3.8: the server's share is "in the same group as the KeyShareEntry
/// value offered by the client". A share named for another group is refused before it is
/// read, though it is one this client's group would take.
#[test]
fn a_server_share_for_another_group_is_refused() {
    // secp521r1, which is not a group here, and no group at all.
    let others = EVERY_GROUP.map(SupportedGroup::named_group);
    for group in EVERY_GROUP {
        for selected in others.into_iter().chain([NamedGroup(0x0019), NamedGroup(0)]) {
            if selected == group.named_group() {
                continue;
            }
            let (client, _, server_share) = exchange(group);
            let mut secret = SharedSecret::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
            let refused =
                client.shared_secret_out(selected, &server_share, &mut secret).unwrap_err();
            assert_eq!(
                refused,
                TLSError::IllegalParameter(
                    "a server key share for a group that is not the client share's"
                ),
                "{group:?} {selected:?}"
            );
            assert_eq!(alert(refused), ILLEGAL);
            assert_eq!(secret.key_type(), KeyType::Zeroized);
        }
    }
}

/*** X25519MLKEM768 against the KEM ***/

/// The group is `bouncycastle_hybrid`'s KEM with nothing added: the same draws give the
/// same client share, server share and secret.
#[test]
fn the_hybrid_is_the_kem() {
    let (pk, sk) = X25519MLKEM768PrivateKey::generate(&mut counting(0)).unwrap();
    let client = ClientKeyShare::<X25519MLKEM768>::generate(&mut counting(0)).unwrap();
    let mut client_share = [0u8; 1216];
    assert_eq!(client.share_out(&mut client_share), Ok(1216));
    assert_eq!(client_share, pk.encode());

    let (ciphertext, kem_secret) = pk.encaps(&mut counting(0x5C), RawSharedSecret).unwrap();
    let mut server_share = [0u8; 1120];
    let mut server_secret = KeyMaterial::<64>::new();
    assert_eq!(
        server_share_out::<X25519MLKEM768>(
            &mut counting(0x5C),
            &client_share,
            &mut server_share,
            &mut server_secret,
        ),
        Ok(1120)
    );
    assert_eq!(server_share, ciphertext);
    assert_eq!(server_secret, kem_secret);

    let mut client_secret = KeyMaterial::<64>::new();
    assert_eq!(client.shared_secret_out(&server_share, &mut client_secret), Ok(64));
    assert_eq!(client_secret, sk.decaps(&ciphertext, RawSharedSecret).unwrap());
    assert_eq!(client_secret, kem_secret);
}

/*** mlkem512, mlkem768 and mlkem1024 against Wycheproof ***/

fn wycheproof_tests(file: &str, tests: u64) -> Vec<Value> {
    let doc = wycheproof_json(file);
    assert_eq!(doc["numberOfTests"].as_u64().unwrap(), tests, "{file}");
    doc["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["tests"].as_array().unwrap().clone())
        .collect()
}

/// The client's side against Wycheproof's `mlkem_*_test.json`. Key generation draws the
/// vector's seed, (d, z) of FIPS 203 Algorithm 19, so the share is the vector's
/// encapsulation key and the secret of its ciphertext is its K: the same for a ciphertext
/// that is not the key's, which ML-KEM rejects implicitly. A ciphertext of another length
/// is `illegal_parameter` (draft-ietf-tls-mlkem-11 Section 4.2).
fn wycheproof_mlkem_client<G: Group>(file: &str, group: SupportedGroup, tests: u64)
where
    G::Secret: Default,
{
    assert_eq!(group.named_group(), G::NAMED_GROUP);
    let (mut agreed, mut refused, mut seeds_skipped) = (0, 0, 0);
    for test in wycheproof_tests(file, tests) {
        let id = test["tcId"].as_u64().unwrap();
        let seed = test["seed"].as_str().unwrap();
        // Twenty vectors are a seed of another length for a key to be made from: a
        // client's key comes of the RNG, which gives the length asked of it.
        if seed.len() != 128 {
            assert_eq!(test["result"], "invalid", "{file} tcId {id}");
            seeds_skipped += 1;
            continue;
        }
        let ciphertext = h(test["c"].as_str().unwrap());
        let typed = ClientKeyShare::<G>::generate(&mut fixed(seed)).unwrap();
        let run_time = AnyClientKeyShare::generate(group, &mut fixed(seed)).unwrap();
        let mut share = vec![0u8; G::CLIENT_SHARE_LEN];
        assert_eq!(typed.share_out(&mut share), Ok(G::CLIENT_SHARE_LEN));
        assert_eq!(share, h(test["ek"].as_str().unwrap()), "{file} tcId {id}");

        let mut secret = G::Secret::default();
        let mut wide = SharedSecret::new();
        let typed = typed.shared_secret_out(&ciphertext, &mut secret);
        let run_time = run_time.shared_secret_out(G::NAMED_GROUP, &ciphertext, &mut wide);
        assert_eq!(typed, run_time, "{file} tcId {id}");
        if test["result"] == "valid" {
            assert_eq!(typed, Ok(32), "{file} tcId {id}");
            let expected = h(test["K"].as_str().unwrap());
            assert_eq!(secret.ref_to_bytes(), expected, "{file} tcId {id}");
            assert_eq!(wide.ref_to_bytes(), expected, "{file} tcId {id}");
            assert_eq!(secret.key_type(), KeyType::CryptographicRandom);
            assert_eq!(secret.security_strength(), G::SECURITY_STRENGTH);
            agreed += 1;
        } else {
            assert_ne!(ciphertext.len(), G::SERVER_SHARE_LEN, "{file} tcId {id}");
            assert_eq!(
                typed,
                Err(TLSError::IllegalParameter("a server key share of the wrong length")),
                "{file} tcId {id}"
            );
            assert_eq!(alert(typed.unwrap_err()), ILLEGAL);
            assert_eq!(secret.key_type(), KeyType::Zeroized);
            assert_eq!(wide.key_type(), KeyType::Zeroized);
            refused += 1;
        }
    }
    assert_eq!((agreed, refused, seeds_skipped), (tests - 40, 20, 20), "{file}");
}

/// The server's side against Wycheproof's `mlkem_*_encaps_test.json`. Encapsulation
/// draws the vector's m, so the share is the vector's ciphertext and the secret its K. An
/// encapsulation key of another length, or with a coefficient that is not reduced, fails
/// "the encapsulation key check described in Section 7.2 of [FIPS203]" and is
/// `illegal_parameter` (draft-ietf-tls-mlkem-11 Section 4.2).
fn wycheproof_mlkem_server<G: Group>(
    file: &str,
    group: SupportedGroup,
    tests: u64,
    overflowing: usize,
) where
    G::Secret: Default,
{
    assert_eq!(group.named_group(), G::NAMED_GROUP);
    let (mut agreed, mut too_short, mut not_reduced, mut flagged) = (0, 0, 0, 0);
    for test in wycheproof_tests(file, tests) {
        let id = test["tcId"].as_u64().unwrap();
        let key = h(test["ek"].as_str().unwrap());
        let m = test["m"].as_str().unwrap();
        let mut share = vec![0xFFu8; G::SERVER_SHARE_LEN];
        let mut wide_share = vec![0xFFu8; G::SERVER_SHARE_LEN];
        let mut secret = G::Secret::default();
        let mut wide = SharedSecret::new();
        let typed = server_share_out::<G>(&mut fixed(m), &key, &mut share, &mut secret);
        let run_time = any_server_share_out(group, &mut fixed(m), &key, &mut wide_share, &mut wide);
        assert_eq!(typed, run_time, "{file} tcId {id}");
        assert_eq!(share, wide_share, "{file} tcId {id}");
        if test["result"] == "valid" {
            assert_eq!(typed, Ok(G::SERVER_SHARE_LEN), "{file} tcId {id}");
            assert_eq!(share, h(test["c"].as_str().unwrap()), "{file} tcId {id}");
            let expected = h(test["K"].as_str().unwrap());
            assert_eq!(secret.ref_to_bytes(), expected, "{file} tcId {id}");
            assert_eq!(wide.ref_to_bytes(), expected, "{file} tcId {id}");
            assert_eq!(wide.security_strength(), G::SECURITY_STRENGTH);
            agreed += 1;
            continue;
        }
        let refused = typed.unwrap_err();
        assert_eq!(alert(refused), ILLEGAL, "{file} tcId {id}");
        assert!(share.iter().all(|b| *b == 0), "{file} tcId {id}");
        assert_eq!(secret.key_type(), KeyType::Zeroized);
        assert_eq!(wide.key_type(), KeyType::Zeroized);
        if key.len() != G::CLIENT_SHARE_LEN {
            assert_eq!(
                refused,
                TLSError::IllegalParameter("a client key share of the wrong length")
            );
            too_short += 1;
        } else {
            assert_eq!(
                refused,
                TLSError::IllegalParameter("a key share that fails the encapsulation key check"),
                "{file} tcId {id}"
            );
            if test["flags"].as_array().is_some_and(|flags| !flags.is_empty()) {
                assert_eq!(test["flags"][0], "ModulusOverflow", "{file} tcId {id}");
                flagged += 1;
            } else {
                assert_eq!(test["comment"], "Public key not reduced", "{file} tcId {id}");
                not_reduced += 1;
            }
        }
    }
    assert_eq!((agreed, too_short, not_reduced, flagged), (133, 20, 100, overflowing), "{file}");
}

#[test]
fn the_mlkem_groups_give_wycheproofs_shares_and_secrets() {
    wycheproof_mlkem_client::<MLKEM512>("mlkem_512_test.json", SupportedGroup::MLKEM512, 200);
    wycheproof_mlkem_client::<MLKEM768>("mlkem_768_test.json", SupportedGroup::MLKEM768, 201);
    wycheproof_mlkem_client::<MLKEM1024>("mlkem_1024_test.json", SupportedGroup::MLKEM1024, 202);
    wycheproof_mlkem_server::<MLKEM512>(
        "mlkem_512_encaps_test.json",
        SupportedGroup::MLKEM512,
        261,
        8,
    );
    wycheproof_mlkem_server::<MLKEM768>(
        "mlkem_768_encaps_test.json",
        SupportedGroup::MLKEM768,
        265,
        12,
    );
    wycheproof_mlkem_server::<MLKEM1024>(
        "mlkem_1024_encaps_test.json",
        SupportedGroup::MLKEM1024,
        269,
        16,
    );
}

/// draft-ietf-tls-mlkem-11 Section 4.2, on a share made here: the server's encapsulation
/// key check and the client's check of the ciphertext's length, each `illegal_parameter`
/// with the outputs left cleared; and a ciphertext that was damaged, which is no error.
/// ML-KEM rejects it implicitly, and the two sides hold different secrets, which the
/// Finished messages then show.
fn mlkem_checks<G: Group>(group: SupportedGroup, decodes: fn(&[u8]) -> bool)
where
    G::Secret: Default,
{
    let (client, good_client_share, good_server_share) = exchange(group);
    let server = |share: &[u8]| {
        let mut out = vec![0xFFu8; G::SERVER_SHARE_LEN];
        let mut secret = G::Secret::default();
        let result =
            server_share_out::<G>(&mut DefaultRNG::default(), share, &mut out, &mut secret);
        if result.is_err() {
            assert!(out.iter().all(|b| *b == 0));
            assert_eq!(secret.key_type(), KeyType::Zeroized);
        }
        result
    };
    assert_eq!(server(&good_client_share), Ok(G::SERVER_SHARE_LEN));
    assert!(decodes(&good_client_share));

    // FIPS 203 Section 7.2's modulus check: a first coefficient of 0xFFF is not below q.
    let mut not_reduced = good_client_share.clone();
    not_reduced[0] = 0xFF;
    not_reduced[1] |= 0x0F;
    assert!(!decodes(&not_reduced));
    let refused = server(&not_reduced).unwrap_err();
    assert_eq!(
        refused,
        TLSError::IllegalParameter("a key share that fails the encapsulation key check")
    );
    assert_eq!(alert(refused), ILLEGAL);
    // And its type check, the length.
    for len in [G::CLIENT_SHARE_LEN - 1, G::CLIENT_SHARE_LEN + 1] {
        let mut share = good_client_share.clone();
        share.resize(len, 0);
        let refused = server(&share).unwrap_err();
        assert_eq!(refused, TLSError::IllegalParameter("a client key share of the wrong length"));
        assert_eq!(alert(refused), ILLEGAL);
    }

    // "the client MUST check if the ciphertext length matches the selected parameter set".
    for len in [G::SERVER_SHARE_LEN - 1, G::SERVER_SHARE_LEN + 1] {
        let mut share = good_server_share.clone();
        share.resize(len, 0);
        let client = ClientKeyShare::<G>::generate(&mut DefaultRNG::default()).unwrap();
        let mut secret = G::Secret::default();
        let refused = client.shared_secret_out(&share, &mut secret).unwrap_err();
        assert_eq!(refused, TLSError::IllegalParameter("a server key share of the wrong length"));
        assert_eq!(alert(refused), ILLEGAL);
        assert_eq!(secret.key_type(), KeyType::Zeroized);
    }

    // The server's secret of this exchange, from the client's, and another's of a
    // damaged ciphertext.
    let mut intact = SharedSecret::new();
    let mut damaged_share = good_server_share.clone();
    damaged_share[0] ^= 1;
    let again = AnyClientKeyShare::generate(group, &mut DefaultRNG::default()).unwrap();
    let mut other = SharedSecret::new();
    assert_eq!(again.shared_secret_out(G::NAMED_GROUP, &damaged_share, &mut other), Ok(32));
    assert_eq!(client.shared_secret_out(G::NAMED_GROUP, &good_server_share, &mut intact), Ok(32));
    assert_ne!(intact.ref_to_bytes(), other.ref_to_bytes());
    assert_eq!(other.key_type(), KeyType::CryptographicRandom);
}

#[test]
fn the_mlkem_groups_checks() {
    mlkem_checks::<MLKEM512>(SupportedGroup::MLKEM512, |key| {
        MLKEM512PublicKey::from_bytes(key).is_ok()
    });
    mlkem_checks::<MLKEM768>(SupportedGroup::MLKEM768, |key| {
        MLKEM768PublicKey::from_bytes(key).is_ok()
    });
    mlkem_checks::<MLKEM1024>(SupportedGroup::MLKEM1024, |key| {
        MLKEM1024PublicKey::from_bytes(key).is_ok()
    });
}

/// "Implementations MUST NOT reuse randomness in the generation of ML-KEM ciphertexts"
/// (draft-ietf-tls-mlkem-11 Section 4.2): two answers to one client share are two
/// ciphertexts and two secrets, and two clients are two encapsulation keys.
#[test]
fn an_mlkem_share_is_made_afresh() {
    for group in [SupportedGroup::MLKEM512, SupportedGroup::MLKEM768, SupportedGroup::MLKEM1024] {
        let (_, client_share, server_share) = exchange(group);
        let (_, other_client_share, _) = exchange(group);
        assert_ne!(client_share, other_client_share, "{group:?}");
        let mut rng = DefaultRNG::default();
        let mut again = vec![0u8; group.server_share_len()];
        let mut secret = SharedSecret::new();
        any_server_share_out(group, &mut rng, &client_share, &mut again, &mut secret).unwrap();
        assert_ne!(again, server_share, "{group:?}");
        let mut third = vec![0u8; group.server_share_len()];
        let mut third_secret = SharedSecret::new();
        any_server_share_out(group, &mut rng, &client_share, &mut third, &mut third_secret)
            .unwrap();
        assert_ne!(third, again, "{group:?}");
        assert_ne!(third_secret.ref_to_bytes(), secret.ref_to_bytes(), "{group:?}");
    }
}

/*** The groups as data ***/

#[test]
fn the_groups_are_the_registrys() {
    let expected = [
        (SupportedGroup::X25519MLKEM768, 0x11EC, 1216, 1120),
        (SupportedGroup::X25519, 0x001D, 32, 32),
        (SupportedGroup::Secp256r1, 0x0017, 65, 65),
        (SupportedGroup::Secp384r1, 0x0018, 97, 97),
        // RFC 8998 Section 2: "NamedGroup curveSM2 = { 41 }".
        (SupportedGroup::CurveSM2, 41, 65, 65),
        // draft-ietf-tls-mlkem-11 Section 4.1, and FIPS 203 Table 3's sizes.
        (SupportedGroup::MLKEM512, 0x0200, 800, 768),
        (SupportedGroup::MLKEM768, 0x0201, 1184, 1088),
        (SupportedGroup::MLKEM1024, 0x0202, 1568, 1568),
    ];
    assert_eq!(expected.map(|(group, ..)| group), EVERY_GROUP);
    for (group, codepoint, client_len, server_len) in expected {
        assert_eq!(group.named_group(), NamedGroup(codepoint));
        assert_eq!(SupportedGroup::from_named_group(NamedGroup(codepoint)), Some(group));
        assert!(is_supported(NamedGroup(codepoint)));
        assert_eq!(group.client_share_len(), client_len);
        assert_eq!(group.server_share_len(), server_len);
    }
    assert_eq!(
        (MAX_CLIENT_SHARE_LEN, MAX_SERVER_SHARE_LEN, MAX_SHARED_SECRET_LEN),
        (1568, 1568, 64)
    );
    // secp521r1, x448, ffdhe2048, the codepoints either side of curveSM2,
    // SecP256r1MLKEM768, the codepoints either side of the ML-KEM groups, and a private one.
    for absent in [0x0019, 0x001E, 0x0100, 0x0028, 0x002A, 0x11EB, 0x01FF, 0x0203, 0xFE00, 0] {
        assert_eq!(SupportedGroup::from_named_group(NamedGroup(absent)), None, "{absent:#x}");
        assert!(!is_supported(NamedGroup(absent)));
    }
}

/// The default offer: shares for the hybrid and x25519, and the hybrid, x25519, secp256r1
/// and secp384r1 supported. The ML-KEM groups are for a configuration to name, and
/// curveSM2 for one of RFC 8998's profile.
/// "Each KeyShareEntry value MUST correspond to a group offered in the "supported_groups"
/// extension and MUST appear in the same order" (RFC 9846 Section 4.3.8).
#[test]
fn the_default_offer() {
    assert_eq!(
        DEFAULT_SUPPORTED_GROUPS,
        [
            SupportedGroup::X25519MLKEM768,
            SupportedGroup::X25519,
            SupportedGroup::Secp256r1,
            SupportedGroup::Secp384r1,
        ]
    );
    assert_eq!(SupportedGroup::ALL[..4], DEFAULT_SUPPORTED_GROUPS);
    assert_eq!(
        SupportedGroup::ALL[4..],
        [SupportedGroup::MLKEM512, SupportedGroup::MLKEM768, SupportedGroup::MLKEM1024]
    );
    assert_eq!(bouncycastle_tls::shangmi::GROUPS, [SupportedGroup::CurveSM2]);
    assert_eq!(DEFAULT_KEY_SHARES, [SupportedGroup::X25519MLKEM768, SupportedGroup::X25519]);
    let positions = DEFAULT_KEY_SHARES
        .map(|share| DEFAULT_SUPPORTED_GROUPS.iter().position(|g| *g == share).unwrap());
    assert!(positions.is_sorted());
}

/*** What is refused ***/

/// A share of any length but the group's is `illegal_parameter`, on both sides, and the
/// outputs are left cleared.
#[test]
fn a_share_of_the_wrong_length_is_refused() {
    for group in EVERY_GROUP {
        let (_, client_share, server_share) = exchange(group);
        for wrong in [
            Vec::new(),
            client_share[..client_share.len() - 1].to_vec(),
            [client_share.as_slice(), &[0]].concat(),
            vec![4u8; 33],
        ] {
            let mut out = [0xFFu8; MAX_SERVER_SHARE_LEN];
            let mut secret = SharedSecret::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
            let refused = any_server_share_out(
                group,
                &mut DefaultRNG::default(),
                &wrong,
                &mut out,
                &mut secret,
            )
            .unwrap_err();
            assert!(matches!(refused, TLSError::IllegalParameter(_)), "{group:?}");
            assert_eq!(alert(refused), ILLEGAL);
            assert_eq!(out, [0u8; MAX_SERVER_SHARE_LEN]);
            assert_eq!(secret.key_type(), KeyType::Zeroized);
        }
        for wrong in [
            Vec::new(),
            server_share[..server_share.len() - 1].to_vec(),
            [server_share.as_slice(), &[0]].concat(),
        ] {
            let (client, _, _) = exchange(group);
            let mut secret = SharedSecret::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
            let refused =
                client.shared_secret_out(group.named_group(), &wrong, &mut secret).unwrap_err();
            assert!(matches!(refused, TLSError::IllegalParameter(_)), "{group:?}");
            assert_eq!(secret.key_type(), KeyType::Zeroized);
        }
    }
}

/// The typed forms clear what they are handed before they look at the peer's share.
#[test]
fn the_typed_forms_clear_their_outputs_first() {
    let stale = || KeyMaterial::<32>::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
    let mut out = [0xFFu8; 40];
    let mut secret = stale();
    let refused =
        server_share_out::<X25519>(&mut DefaultRNG::default(), &[0; 31], &mut out, &mut secret)
            .unwrap_err();
    assert!(matches!(refused, TLSError::IllegalParameter(_)));
    assert_eq!(out, [0u8; 40]);
    assert_eq!(secret.key_type(), KeyType::Zeroized);

    let client = ClientKeyShare::<X25519>::generate(&mut DefaultRNG::default()).unwrap();
    let mut secret = stale();
    let refused = client.shared_secret_out(&[0; 33], &mut secret).unwrap_err();
    assert!(matches!(refused, TLSError::IllegalParameter(_)));
    assert_eq!(secret.key_type(), KeyType::Zeroized);
}

/// An output buffer shorter than the share is the caller's, with no alert.
#[test]
fn a_short_output_buffer_is_refused() {
    for group in EVERY_GROUP {
        let (client, client_share, _) = exchange(group);
        let mut short = vec![0xFFu8; group.client_share_len() - 1];
        let refused = client.share_out(&mut short).unwrap_err();
        assert_eq!(refused, TLSError::OutputTooShort { required: group.client_share_len() });
        assert_eq!(alert(refused), None);
        assert!(short.iter().all(|b| *b == 0));

        let mut short = vec![0xFFu8; group.server_share_len() - 1];
        let mut secret = SharedSecret::new();
        let refused = any_server_share_out(
            group,
            &mut DefaultRNG::default(),
            &client_share,
            &mut short,
            &mut secret,
        )
        .unwrap_err();
        assert_eq!(refused, TLSError::OutputTooShort { required: group.server_share_len() });
    }
}

/// Both sides, over a secp group, refuse `share` as the peer's.
fn assert_point_refused(group: SupportedGroup, share: &[u8], why: &str) {
    let mut out = [0u8; MAX_SERVER_SHARE_LEN];
    let mut secret = SharedSecret::new();
    let refused =
        any_server_share_out(group, &mut DefaultRNG::default(), share, &mut out, &mut secret)
            .unwrap_err();
    assert!(matches!(refused, TLSError::IllegalParameter(_)), "{group:?} server: {why}");
    assert_eq!(alert(refused), ILLEGAL);
    assert_eq!(secret.key_type(), KeyType::Zeroized);

    let (client, _, _) = exchange(group);
    let refused = client.shared_secret_out(group.named_group(), share, &mut secret).unwrap_err();
    assert!(matches!(refused, TLSError::IllegalParameter(_)), "{group:?} client: {why}");
    assert_eq!(alert(refused), ILLEGAL);
}

/// RFC 9846 Section 4.3.8.2: `legacy_form = 4`, and a point on the curve.
#[test]
fn a_secp_share_is_an_uncompressed_point_on_the_curve() {
    for group in [SupportedGroup::Secp256r1, SupportedGroup::Secp384r1, SupportedGroup::CurveSM2] {
        let (_, good, _) = exchange(group);
        let coordinate = (good.len() - 1) / 2;

        // Another form octet over the same coordinates, at the share's own length.
        for form in [0u8, 2, 3, 5, 6, 7] {
            let mut share = good.clone();
            share[0] = form;
            assert_point_refused(group, &share, "the form octet");
            // By the rule of the one form, before the key's decoding is asked.
            let (client, _, _) = exchange(group);
            let mut secret = SharedSecret::new();
            assert_eq!(
                client.shared_secret_out(group.named_group(), &share, &mut secret),
                Err(TLSError::IllegalParameter("a key share that is not an uncompressed point"))
            );
        }
        // The compressed form of the same point, which the key type under the group reads.
        let mut compressed = good[..1 + coordinate].to_vec();
        compressed[0] = 2 | (good[good.len() - 1] & 1);
        assert_point_refused(group, &compressed, "a compressed point");
        // Off the curve: Y changed.
        let mut off = good.clone();
        *off.last_mut().unwrap() ^= 1;
        assert_point_refused(group, &off, "a point off the curve");
        // Coordinates out of range: X is all ones, above p.
        let mut large = good.clone();
        large[1..1 + coordinate].fill(0xFF);
        assert_point_refused(group, &large, "a coordinate above p");
        // (0, 0), which no curve here holds.
        let mut zero = vec![0u8; good.len()];
        zero[0] = 4;
        assert_point_refused(group, &zero, "the origin");
    }
}

/// Wycheproof's ECDH point files: every point it calls invalid, and the compressed one it
/// calls acceptable, is refused as a key share; every valid one is taken by a server.
#[test]
fn the_wycheproof_points_are_judged_as_tls_judges_them() {
    for (file, group, tests, refused_expected) in [
        ("ecdh_secp256r1_ecpoint_test.json", SupportedGroup::Secp256r1, 355, 25),
        ("ecdh_secp384r1_ecpoint_test.json", SupportedGroup::Secp384r1, 790, 19),
    ] {
        let doc = wycheproof_json(file);
        assert_eq!(doc["numberOfTests"].as_u64().unwrap(), tests, "{file}");
        let mut refused = 0;
        for test in doc["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|g| g["tests"].as_array().unwrap())
        {
            let share = h(test["public"].as_str().unwrap());
            let id = &test["tcId"];
            let result = test["result"].as_str().unwrap();
            let compressed =
                test["flags"].as_array().unwrap().iter().any(|f| f == "CompressedPoint");
            if result == "valid" {
                assert!(!compressed, "{file} tcId {id}");
                let mut out = [0u8; MAX_SERVER_SHARE_LEN];
                let mut secret = SharedSecret::new();
                any_server_share_out(
                    group,
                    &mut DefaultRNG::default(),
                    &share,
                    &mut out,
                    &mut secret,
                )
                .unwrap_or_else(|e| panic!("{file} tcId {id}: a valid point refused: {e}"));
            } else {
                assert!(result == "invalid" || compressed, "{file} tcId {id}: {result}");
                assert_point_refused(group, &share, &format!("{file} tcId {id}"));
                refused += 1;
            }
        }
        assert_eq!(refused, refused_expected, "{file}");
    }
}

/// RFC 9846 Section 7.4.2: the all-zero X25519 secret, which a share of small order gives
/// (RFC 7748 Section 6.1; u = 0 and u = 1 are two of them).
#[test]
fn an_x25519_share_that_gives_the_zero_secret_is_refused() {
    for u in [0u8, 1] {
        let mut small_order = [0u8; 32];
        small_order[0] = u;

        let mut out = [0xFFu8; 32];
        let mut secret = KeyMaterial::<32>::new();
        let refused = server_share_out::<X25519>(
            &mut DefaultRNG::default(),
            &small_order,
            &mut out,
            &mut secret,
        )
        .unwrap_err();
        assert_eq!(refused, TLSError::IllegalParameter("the key share gives no shared secret"));
        assert_eq!(alert(refused), ILLEGAL);
        assert_eq!(out, [0u8; 32]);
        assert_eq!(secret.key_type(), KeyType::Zeroized);

        let client = ClientKeyShare::<X25519>::generate(&mut DefaultRNG::default()).unwrap();
        let refused = client.shared_secret_out(&small_order, &mut secret).unwrap_err();
        assert_eq!(refused, TLSError::IllegalParameter("the key share gives no shared secret"));
        assert_eq!(secret.key_type(), KeyType::Zeroized);
    }
}

/// RFC 10024 Section 4.2: the encapsulation key check on the server,
/// and Section 4.3: the X25519 half's all-zero check on both sides.
#[test]
fn the_hybrids_checks() {
    let (client, good_client_share, good_server_share) = exchange(SupportedGroup::X25519MLKEM768);
    let server = |share: &[u8]| {
        let mut out = [0xFFu8; 1120];
        let mut secret = KeyMaterial::<64>::new();
        let result = server_share_out::<X25519MLKEM768>(
            &mut DefaultRNG::default(),
            share,
            &mut out,
            &mut secret,
        );
        if result.is_err() {
            assert_eq!(out, [0u8; 1120]);
            assert_eq!(secret.key_type(), KeyType::Zeroized);
        }
        result
    };
    assert_eq!(server(&good_client_share), Ok(1120));

    // FIPS 203 Section 7.2's modulus check: a first coefficient of 0xFFF is not below q.
    let mut not_reduced = good_client_share.clone();
    not_reduced[0] = 0xFF;
    not_reduced[1] |= 0x0F;
    assert!(X25519MLKEM768PublicKey::from_bytes(&not_reduced).is_err());
    let refused = server(&not_reduced).unwrap_err();
    assert_eq!(
        refused,
        TLSError::IllegalParameter("a key share that fails the encapsulation key check")
    );
    assert_eq!(alert(refused), ILLEGAL);

    // The X25519 half of the client's share of small order.
    let mut small_order = good_client_share.clone();
    small_order[1184..].fill(0);
    let refused = server(&small_order).unwrap_err();
    assert_eq!(refused, TLSError::IllegalParameter("the key share gives no shared secret"));
    assert_eq!(alert(refused), ILLEGAL);

    // And of the server's share, at the client.
    let mut small_order = good_server_share.clone();
    small_order[1088..].fill(0);
    let mut secret = SharedSecret::new();
    let refused = client
        .shared_secret_out(NamedGroup::X25519MLKEM768, &small_order, &mut secret)
        .unwrap_err();
    assert_eq!(refused, TLSError::IllegalParameter("the key share gives no shared secret"));
    assert_eq!(alert(refused), ILLEGAL);
    assert_eq!(secret.key_type(), KeyType::Zeroized);

    // "the client MUST check if the ciphertext length matches the selected group".
    let client = ClientKeyShare::<X25519MLKEM768>::generate(&mut DefaultRNG::default()).unwrap();
    let mut secret = KeyMaterial::<64>::new();
    let refused = client.shared_secret_out(&good_server_share[..1119], &mut secret).unwrap_err();
    assert_eq!(refused, TLSError::IllegalParameter("a server key share of the wrong length"));
}

/// A damaged ML-KEM ciphertext is not an error: ML-KEM rejects implicitly, and the two
/// sides hold different secrets, which the Finished messages then show.
#[test]
fn a_damaged_hybrid_ciphertext_gives_another_secret() {
    let mut rng = DefaultRNG::default();
    let client = ClientKeyShare::<X25519MLKEM768>::generate(&mut rng).unwrap();
    let mut client_share = [0u8; 1216];
    client.share_out(&mut client_share).unwrap();
    let mut server_share = [0u8; 1120];
    let mut server_secret = KeyMaterial::<64>::new();
    server_share_out::<X25519MLKEM768>(
        &mut rng, &client_share, &mut server_share, &mut server_secret,
    )
    .unwrap();
    server_share[0] ^= 1;
    let mut client_secret = KeyMaterial::<64>::new();
    assert_eq!(client.shared_secret_out(&server_share, &mut client_secret), Ok(64));
    assert_ne!(client_secret.ref_to_bytes(), server_secret.ref_to_bytes());
    // The X25519 half is untouched.
    assert_eq!(client_secret.ref_to_bytes()[32..], server_secret.ref_to_bytes()[32..]);
}

/// The RNG is held to what the group's algorithm requires, which each group states: the
/// hybrid ML-KEM-768's 192 bits, above the 128 its secret claims. A weaker one is this
/// side's failure, `internal_error`, in either role, and `rng_strength` says beforehand
/// which groups an RNG serves.
#[test]
fn a_group_states_the_rng_strength_it_needs() {
    assert_eq!(
        EVERY_GROUP.map(SupportedGroup::rng_strength),
        [
            SecurityStrength::_192bit,
            SecurityStrength::_128bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_128bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_256bit,
        ]
    );
    assert_eq!(MLKEM512::RNG_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(MLKEM768::RNG_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(MLKEM1024::RNG_STRENGTH, SecurityStrength::_256bit);
    assert_eq!(X25519MLKEM768::RNG_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(X25519::RNG_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(<ECCDH<P256>>::RNG_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(<ECCDH<P384>>::RNG_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(<ECCDH<CurveSM2>>::RNG_STRENGTH, SecurityStrength::_128bit);

    for strength in [
        SecurityStrength::_112bit,
        SecurityStrength::_128bit,
        SecurityStrength::_192bit,
        SecurityStrength::_256bit,
    ] {
        for group in EVERY_GROUP {
            let serves = strength >= group.rng_strength();
            let mut rng = counting(0);
            rng.set_security_strength(strength);
            assert_eq!(rng.security_strength(), strength);

            let generated = AnyClientKeyShare::generate(group, &mut rng);
            assert_eq!(generated.is_ok(), serves, "{group:?} client at {strength:?}");
            if let Err(refused) = generated {
                assert!(matches!(refused, TLSError::KeyExchange(_)), "{group:?}");
                assert_eq!(alert(refused), INTERNAL);
            }

            let (_, client_share, _) = exchange(group);
            let mut out = [0xFFu8; MAX_SERVER_SHARE_LEN];
            let mut secret = SharedSecret::from_bytes_as_type(&[1; 16], KeyType::MACKey).unwrap();
            let responded =
                any_server_share_out(group, &mut rng, &client_share, &mut out, &mut secret);
            assert_eq!(responded.is_ok(), serves, "{group:?} server at {strength:?}");
            if let Err(refused) = responded {
                assert!(matches!(refused, TLSError::KeyExchange(_)), "{group:?}");
                assert_eq!(alert(refused), INTERNAL);
                assert_eq!(out, [0u8; MAX_SERVER_SHARE_LEN]);
                assert_eq!(secret.key_type(), KeyType::Zeroized);
            }
        }
    }
}
