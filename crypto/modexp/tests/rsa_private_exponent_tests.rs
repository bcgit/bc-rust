//! Tests for [`RSAPrivateComponents::private_exponent_be_out`]: the private exponent
//! `d = e^-1 mod LCM(p - 1, q - 1)` at every signing size, against values Python's integers
//! compute for keys with that `d` (RFC 10073 Appendix E's RSA components) or no `d` at all
//! (`rsa_rsa_8192_tests.rs`'s key). Where the exponent below `LCM(p - 1, q - 1)` and the one below
//! `(p - 1)(q - 1)` differ, the constants are the former, which is FIPS 186-5's. And for
//! [`RSAPrivateComponents::check_private_exponent_be`], which accepts any `d` RFC 8017 §3.2
//! allows and nothing else.

use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
use bouncycastle_core::hex;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::{
    RSA2048, RSA3072, RSA4096, RSA8192, RSAPrivateComponents, RSAPrivateKey, RSASSA_PSS,
    RSASigningSize,
};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};

// 2048: the RSA component of RFC 10073 Appendix E's id-MLDSA44-RSA2048-PKCS15-SHA256; LCM-based d differs from the phi-based one
const P_2048: &str = "faf1b076026d0e21d596faaa6880bdaae8e2278469b64a48445ace4ba96f3fd0b16f5b9108ea2e5dd7baf450cad9585f7a064339e49da189a02311bc20d9f1115d40e97d04660ddbea929b009a37afc1c7b23b37b6f6a3d8b1c8874810ac82170d95ac3709f20aa5f5c2ca3e83992944b1051db7833bbb3af18b4fe1b09ae3b1";
const Q_2048: &str = "d7b03e7019fc0874a13cd285a226549516d9f0127eb9feb6563bc1f458bb5dbe34472b706520aec9cfc46b0a9bf1fae58427c720425413f14439f3799649e1535232dcb3894bdc7325efc5a457a138fb923a5ce4101d7d1afa850b9fcad06afd8b9deafb30b624c08bd4c788bb005809cbc4cf8bf018c857cdee2f150e996cc3";
const E_2048: u64 = 65537;
const D_2048: &str = "0b5a697114bf8ea8aae2859c3c76203f88ab1c64b7079b15a2a08cc81b1124dc2dd00d0178a709357f272fd5d7459647e110400f2afb90e780f1a753ba97b917b8bbcd7ca75ce52012acc2a8c533b468772d0a39114dddd4459d0bbcc3e512f0128c8da3608a368e0ff6a75f86e5f0455d731736b6976f49591eaf8a59e3a732606c7fe7388750f7e70746cb365f97f17930cef48663bdd45f284cb99bfdbdab50b86974304e3916c5e42a51d776adb687944e5f2e4e03f0839e7b53b0ee253e6f3e51aba8797c7e22061bfd71c442f1a120d82eed3eb34bae8622f184830510a7b4540983d04a828533b86cea53bed3ea79907596d65b1d5463acbd778c6931";
// 3072: the RSA component of RFC 10073 Appendix E's id-MLDSA65-RSA3072-PSS-SHA512; LCM-based d equals the phi-based one
const P_3072: &str = "e019eb2e335eb3876f2d6fff68cde6698e8621cb81e678e8d8b1ef84c72a8f3c4f2b02bfd2f4799dfc9db252805618035e1e4fd88ca3b02c315731c4a2ce6f278d89dc01fab4c8f02fdccfaac8087630a3ddbc0d1f0b2c09ff647465f05720fb335426345454e9e2f059aa0f6b4494a669b40416d973c757907c8a752e1fec7e8a1c7a70448bdb9405d653f5be2ef469610846841477ab581aab7786fe44e6c00d074a0b79ee12ce35b1c4599aed3714612ea70c67070316a90e88fa56769dc9";
const Q_3072: &str = "d10ebbe7a2fbacdc4b06f36589a5226e9ba99cfeb12ed0eb44a22a5cd7ccb28ad194887db6cfcecea4c60533b0ce6c999a9c637b5b6d96fd6d29436cb24494cad1ebe8eb10c2864e1046d5574e7626fd3833759d4d47a3830d94e7c2e05c1981041cc58c602a57705887ff111bb5c6baed5ed1b9efe3913ec9d9734f35ea556e00bf58f4a6e7c6cee159bbbc753c8e4d19953c69a706327fa20a042d585d5abb0870346b21ab8111d0ce3c27a2cb523db49e220a3d41fc769074f0e8adba52e3";
const E_3072: u64 = 65537;
const D_3072: &str = "25111ba8109baafed72b1a29431db1884e64a250c499e74e348a8608681d5f6e1478f648c7b41792064e3caecf0ddb0e27dd8361862a60386de51f1804bb55728fa0093e772b031c0819b4182c5ed11d40b91e6a651bee54d71964f2ecfdf8131baa6e12048f1bfbdce8ccc20e751e69d5ac9ea3bee4cd6acf4616134cc1cc34d343fbd5d178c80f123fa3967adccbf077704c956a2236fc245a03fa2c1ef0627ca63ce224baba79d016cb471fff5d2e841a8e15e7acf5f2327e6e88d3b0506a87c412d6ef837ba08218421dbc8edb79eb8f98182bc114a04926dd8e9dba906593de4226ad7a0ecb9fa65624895804bffc87f2d24ecbe94f431639b2dd519fda00094ebb523e7b9f3df2257d0b00ff065a3475ded62a0f7d8493ad48773be9e00ec72f23149d34b5f40774e3150eabb7a9751d866aed1f00f58560f424db69931b92eaa2511539ef18ad64b39b8bb8b113bdc7a0e77d4c10cccaa93979d7e4b28679a1341b8e30ec9a883ff51943f3783dd2380086d1595e9a66f75a2e30cea1";
// 4096: the RSA component of RFC 10073 Appendix E's id-MLDSA65-RSA4096-PSS-SHA512; LCM-based d differs from the phi-based one
const P_4096: &str = "f61dcff7210f3e6f6b117688096095bf0007a1a6eaad3a0c3c48c9c3fe606c647e05d97cd782b9395484d4d19275bb1f049a4093ad73b272fe9ef14398f31fe00f829058a1ed414e80be6fdfc83d1ef8743ad9282aa4abb2dc088427e9f8bcae79e95151c22a33c0d073f1a65dbd4caed4218d4038fa936d481a877d16688790a574c3c2239fa315da9c5f91ec8d5e1b8c3ae69b4f1e34a259ab801f2fc69702bf496ab3f98e7c8d20dc5dd00a8f94df1aad0a832476144f731d15f2ddeca9640d557157e9a0c9fc9de644934caaa18665f413920e123ab30242a00778a55f5f42a15c145f2c67b311fa6026f49fc28781be00ce563161fa1790033e6b838171";
const Q_4096: &str = "ca527ee81f6a8fdf3501ffb9e09e2ee278aa79a355c8ee96a9391ad3a5fda83d5a4bb710496f0ac4afef365c1b17320c0a8262d5be4b638366485f9c9a2cf57b0ba80ea1995e9b71550d986537d15f3bae46180089b5608a715fb0bbeded63dd4950d14549f5c76c1f5c6e39929dabd8a05c263691061db0647882f99cc61f8d9e7bc81d1649842fd824c74f014d8daca41c46013d31a027d26aca485068d693a9185bd12c2a20832e48b02814ae735037612aee5811c9f848bf5a6e75d36e7303b5af8f9312f8ea6e3e119c09977e8313f10cc93b255a0cdc723215a0a5db88ee226a525d136ea7ea0db8afe42807f9206d0ee174e09aa57c7b4e70ee5a983f";
const E_4096: u64 = 65537;
const D_4096: &str = "492df11509219cdba7d3b7324173136ba51d2bdabf0bcb6194e7a8d7ae2af962b4188bb7fead066aaf2bc423b19abb9504d698790db216b2668b921098bbbd1af4fa2b3faa3c0d243e39a0426871338afc4d45f670e88d1543bbf2835b31c9c264f3c2c5ca698aa14a8653c60675883148295df6cd26b25edf6bf80535ea008850f64b3ac30e89657f009e530d58f9382a31c82ac59032815a8d021469cfa5fb3ced7de8bbbaa7ab44f7e7d84ebc61dcac2e9407dfd86acd77fb00190c838843c3f4296aba599ef5b88cf56b6617ef990b8fef32c83b6317a13567947470fb7e532769486fca7d917f4168e0fcad36bb686c2639e26f387555a18a135886924409a90ae149a915a9cad2657141cd94148370977841a0ce2b2615a86fe6f98c1dfded00b66baba4ea1d1e172478e5f00aa3c8831351d17bef7e1ba26b32f6dad7951c288135184aecb816358bdc77cf5776e4f62d2fb9d0faa17f861a04f00f5ce8669ab3430bf342adbbd53c7c689b178bd3f3272de37f79773487bda30e555e5d27e008f994750c7074486323c706306229b265dcd1382b094e908c6fcea99ede0e3dd71ac68459deafdb940b17daff30434e4c64b66b0fcaa28096f12da4ccf6fcd139e1b9a85594c268296ffa95957390fe9cec98b5503e9c17ec41c461e454fa7735aa37747510d63d23cad6c088db32f8c70d754a5d286794fd9118c691";
// 8192: rsa_rsa_8192_tests.rs's genuine_key(), e = 65537; LCM-based d differs from the phi-based one
const P_8192: &str = "ef9beedb39920589dce87e0d41f1ba9d5338550ac9d3f96dc82ad608c14a9385870ff94b064466b741b134cb6a8ae4f5cc786e194ea84d2a6ae488da222292def5ce4481e1670e109fc8bf056efe86771167dc0b28f418b361ff7eaac65f815d6a7c98caab76211a7356e6380041dcd507d124cb61d25c8b6eefd36b20bd1ce750174a372234ba898350211511fe7d7aa20c87a2660869c44d545baa4cd73f39a5922479f4aaf594a58320f732d69460818a7d0b3168068207c075eb13064f674db552ab82a577aec2f93a2af8ffbaaade2a9a8da6da83404712ba3eb0734e43196c13fa6d6781d2681813f6851efdce72586dba7b765bbe71077736745aee55d5c4b2319abff4923f16b45a496eee29f4726a6681852b6ec86825aae3031a2ccbe5e841cd2fdb1718a3d86f516f2a50454123829d28200d1385bfde55204d945dfe4c6dd0aa04eef2606f45a73314c9c6e8036e26c4a33913b19d396084287791ee31a02ef1a02e243ef703c0912a1e062e99dfbd3c790bde925fb5a2cb1e7e90d3482c7fc1397d4abc11d33376e220df8dd0187588abbd3fd54a6b6175342c2fe6242da64a5099c0954c4255b90f57caed4c45c543aff3ea402fb475938e3ebbd763b5346ff91648dbb3d700ad58ed94a438d69aeaff23d3093ddaf276904cef2330d78ee73020ed4f14df1b8a1e1f038c3f4efcb198aca9a87892c469b1e5";
const Q_8192: &str = "cdb932d13e38ee0add329e1ce00c2087a2eb84753d2917817b68b002b0ea62d7656f5fa54bf06f6ce7bec5bf5a944815e2cbc5218657c80aa24e6a1396173d85ccfcd556c20e113075d6801f595c50fcf2d6f25d6f34a582c1c065319c823d2edd16506432adc399e6298f6e1575e39e216c6b3c1c945527b1dee047621be7140a85d1466d55ad69576b2ad8a4f398207e37e435cb776085fa507889f33eedd94f7f23a62cea2f81c432f1fcc2a5105fe952d6a7c34a2abb3c9b35776d94c3c74cb715c9b578c63b51b0701f8cdd15058de9a271cb50aa5935690c51d0ff62084b4c10c9ac8853eb77ee2d29fb78201d6df8f2ed81ae9e7e3a096f5ddd67417483a4d39485ad254b23b4e2f2d18785fd13cacbbf5cbc272245fa10ccadd5ef6ec26798126a967a8f184bf293127472d5db6a0c777f7a4bbc614105324fdb77ae6f4942a86e96bb6a63c967ca1b81cf1757719c85e8888746c82ba3f75883e5120c9f76678a44f2c499d9cb3aab5b3f1f76eae3a004d0f37a02e7f0c1d3ee3856268483fe5829eb5c44ba0f58bff07ed5b308499a61d0a4ebdca773f826ba91182620152d7bb490c052ca75d6866b780bd846e0e8fbeb01087b4e6ee5b4d2d22fae27fa9062406a23692812d7b9b796c5657176891201beeedbc26c601d5cc3a366f64ce7d2402ae08f73c28d70144ec630208e668897171d08798e2dd82b7d9f";
const E_8192: u64 = 65537;
const D_8192: &str = "02f646599b2256c511e4042455e59a5ab4761d9bbb674181505dee1e8a27710816c688c915cc20bab5c9304ebc2b4e157137a287e9469bab03b0bc2872bb01c7a1cdfc10a8b148738536ef4ab52cb5ecab728aced7da8b53c2fece144d9a448e27fef8baf2fb2026d5e08430a0f621a78bc691c530d8b94aeee8dc93f4acf0fedc030a54e03a7827cdf55f22bf9a0a6ec804f5e19b7c03f4dfbd087321d0514d9e825e524116f268d11129a5013772b771413c3bb8fd8fe85eef4a5937274b35120b7eb2783a7213c11dfa3166e70dfb75d43b123d9b4b723a0987dabb6b350cb93bdfee7375be1d8810741c2a45b9ef9c0e5ba1db1ce2502e2695b5a8fe51a45330426f4f3aa19f086d6904d61db3a290785078d4b2c01fb094d69cffd37489e5b1b2d878b627db3ce78a703ab9e08dc243434de9feb98cd4be58f871a8936553fdf4b37ed89503a89dc37fd487cb1fc817f9997eed4f1d0035e5bdacbd877bb9eb2b582f883b9ca56343c5cd7ab1edef2ef95935c95b88e34717dd732216bf4e6a5d962fe0b54a13d2c10bffa12a503924a313e3f7d2253c534eefbafb1614562eb6c0156f27bfae71470f702b4e9c5b8f46fcab29d385ca2119cf2c3aace23b812ecf100196b55e9490df1294bb85266f7a9bce2e2f4460f4605e55938ae9db3788e073b764a446dfbcde9b50fb298a1911b301933a0f31cc555c20ebb84fa9a4146244b372516bf49bea3989a731bfb97154876311acc42e4435846f048bb21a4221d5a363370d406d4436ce16e1c7a84026814a28deabd9a1bc10a7813370d6c8ff85b310a4bdc4bf382e10d2e6840ab726c7931e10ca1207e43f31934944eee3548b12567dcebc2bb180d6f2fab5662a1e6459ba12a79bc7126907f50b62927af543d5e311bb12e7ef2f6040cadbd9f7436e4711ffe03bcf1724272a8d22f1067b6dbf364855220cc1b040048007a93fd244b95eb2e55d16e5bfe218798c35295097b762f10603ddc5b893f39a72577a28600984290bda7db336b57b4c5b22038465f8372c50981b0d37c03825e18f6224f93cfdffbe7eb8eeac9dd69aed581c455481babc8f2422c8ef01ecda2d7343ced37d965903987ba97d9a9c619c30c1f89595d1a085159612d24ac70644a2fc122726a8834a05b7c2810e59f9609a705c32fc66e09d705cb5ceb934a198650619facf481b4cb43df7e4581a95115ad855935020f49d96c74f3dbaa1a5e49b1cb4a55ebf9e0ab22f97aa7441b728bdf27b0456e0cbd113d2682f868096c4abc75f19a6435530102a06845dfadc718c4f76081f298296e20a94de5e7de7c11f77b137153b5f42583c1b633a5e38fe1d96c12a86b50b9a97df898afac562b2270c42e2d15d37875c5917180195cd2e07340a948b424caf7c3515e703948c645e6b45ed371047e7fd6ac9a3c1739d";
// More private exponents of the 2048-bit key, from Python's integers: e^-1 mod (p - 1)(q - 1),
// which is not the one below the LCM, GCD(p - 1, q - 1) being 6; the least d congruent to the
// LCM-based one that is not below n; and dP and dQ, each of which inverts e modulo its own
// prime minus 1 and not modulo the other's.
const D_PHI_2048: &str = "2e975e8938ef2c6873edbe213cfcb63e42839f9f53f1877b98658c069a81980e0dafc952c570c138fe293f7079063ed2c3c2da00f89a98a3ec161d309dd6feaa817a77fb3719bbc822723dd2769e92e3155d6e965e699ba85a0be057cdb385548cf61b992583d00fafecd978d866e471085812fae402991674c67a9852c2a703e99e5249fd23a35aaa49f80dc69011c76aa52a3dce9db281ce7a0d0c5a4ea0ef9105ef77f7eefe3d15ba445cc02df5e0c91ba58cc375248c2e97c3ac64dfb84dcd39f0f1bfca798abc7069d870520029c0ae4fe1b07c937c968d6dc1c74c39d655e0f74c543334078dec131f0d2e046444d76a802d585353bc8c2267f27c35c1";
const D_AT_OR_ABOVE_N_2048: &str = "dec82801eddd41276125d8ba3f9da437e3be2fc464832579653e883f17b3d8076d0e76e94561594a79338d75a1c98989313fdbb9fcb5bf5203cc6a810e135a886d33cc7405c9ed10714da5a2edb4eb482c4f6468dff450ccc036075efebbc14af105e165fe63cf97cfbbd3f76feba94b5ed0fdcfc71a6a17ff0d71de2f1da61b97976e37d4313f487a976e5a978272f521eaf2ac37bf79e4fb12ceaa11e31144d2898d8ade12d7fca4e8c6934bc25eb410c05970ad38c79685762d67e897979aa3240d50345f6ac9c083ef1f6916b2425e71a65f80b1f4711eb1e3d3153a41b2bcc0279a6621c3a0b985d899bb71603608acacb51de22c63c5566ebc592b3491";
const DP_2048: &str = "cfb0f32c688b9bf3b2d477784c6fa90ae81e2d38b149772762b389242402785da04d1b0ae9c6f043290689a8c88aa452b92aafbf1d90bd1eabd3fa9caacfd66e59b11cce24b2d66b9a346667543c1c921456561ea1a6762b25d162ede926edb068c4e4b8d4d967a8bdc3cf2178476e5974ed581007648b6c987785d0b41b2db1";
const DQ_2048: &str = "bd3a61bd05ff090811c183cd3bf236f8ca20903019c0624864256f474965b09bc3cfc0bb8ded7b8b90dd792fc89b268ca04229c012912321e3c297ea4f41280f6aa936d9c895a6a5db5d9ddf4e0623310b1c6b0ca75ac7bc98978b1838de5b4f70632e9a0c2570df008ec0342423ec19440dba2cc28b6b912519577338e8bff3";

/// The components of `p`, `q` and `e`, and their `d` against `expected_d`, `K::K_LEN` bytes.
fn check<K: RSASigningSize>(p: &str, q: &str, e: u64, expected_d: &str) {
    let p = hex::decode(p).unwrap();
    let q = hex::decode(q).unwrap();
    let sk = RSAPrivateComponents::<K>::from_be_primes(&p, &q, &e.to_be_bytes()).unwrap();
    let mut d = Secret::<K::Modulus>::new();
    assert_eq!(sk.private_exponent_be_out(&mut d).unwrap(), K::K_LEN);
    assert_eq!(d.as_ref(), hex::decode(expected_d).unwrap().as_slice(), "{}", K::NAME);
}

#[test]
fn private_exponent_rsa_2048() {
    check::<RSA2048>(P_2048, Q_2048, E_2048, D_2048);
}

#[test]
fn private_exponent_rsa_3072() {
    check::<RSA3072>(P_3072, Q_3072, E_3072, D_3072);
}

#[test]
fn private_exponent_rsa_4096() {
    check::<RSA4096>(P_4096, Q_4096, E_4096, D_4096);
}

#[test]
fn private_exponent_rsa_8192() {
    check::<RSA8192>(P_8192, Q_8192, E_8192, D_8192);
}

/// The same key's exponent from a second call, and from a clone: nothing is consumed.
#[test]
fn private_exponent_is_repeatable() {
    let p = hex::decode(P_2048).unwrap();
    let q = hex::decode(Q_2048).unwrap();
    let sk =
        RSAPrivateComponents::<RSA2048>::from_be_primes(&p, &q, &E_2048.to_be_bytes()).unwrap();
    let mut first = Secret::<[u8; 256]>::new();
    let mut second = Secret::<[u8; 256]>::new();
    sk.private_exponent_be_out(&mut first).unwrap();
    sk.clone().private_exponent_be_out(&mut second).unwrap();
    assert_eq!(*first, *second);
}

/// A key that was never filled has no exponent, and what `out` held is gone.
#[test]
fn private_exponent_of_a_zeroized_key_is_refused() {
    let sk = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::zeroized();
    let mut out = [0xAAu8; 256];
    assert_eq!(
        sk.components().private_exponent_be_out(&mut out),
        Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );
    assert_eq!(out, <[u8; 256]>::ZEROED);
}

/// A stale buffer is overwritten in full, its leading bytes included, where `d` is shorter than
/// the modulus: RFC 10073's 2048-bit `d` has a leading zero byte.
#[test]
fn private_exponent_overwrites_a_stale_buffer() {
    assert!(D_2048.starts_with("0"), "the vector's d is shorter than the modulus");
    let p = hex::decode(P_2048).unwrap();
    let q = hex::decode(Q_2048).unwrap();
    let sk =
        RSAPrivateComponents::<RSA2048>::from_be_primes(&p, &q, &E_2048.to_be_bytes()).unwrap();
    let mut out = [0xAAu8; 256];
    sk.private_exponent_be_out(&mut out).unwrap();
    assert_eq!(out.as_slice(), hex::decode(D_2048).unwrap().as_slice());
}

/// `hex`, a big-endian integer of at most `K::K_LEN` bytes, as `K::K_LEN` bytes.
fn modulus_width<K: RSASigningSize>(hex: &str) -> Secret<K::Modulus> {
    let bytes = hex::decode(hex).unwrap();
    let mut out = Secret::<K::Modulus>::new();
    let width = out.as_ref().len();
    out.as_mut()[width - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// The key of `p`, `q` and `e` accepts `d`.
fn accepts<K: RSASigningSize>(p: &str, q: &str, e: u64, d: &str) {
    let p = hex::decode(p).unwrap();
    let q = hex::decode(q).unwrap();
    let sk = RSAPrivateComponents::<K>::from_be_primes(&p, &q, &e.to_be_bytes()).unwrap();
    assert_eq!(sk.check_private_exponent_be(&modulus_width::<K>(d)), Ok(()), "{}", K::NAME);
}

#[test]
fn the_lcm_based_exponent_is_accepted_at_every_size() {
    accepts::<RSA2048>(P_2048, Q_2048, E_2048, D_2048);
    accepts::<RSA3072>(P_3072, Q_3072, E_3072, D_3072);
    accepts::<RSA4096>(P_4096, Q_4096, E_4096, D_4096);
    accepts::<RSA8192>(P_8192, Q_8192, E_8192, D_8192);
}

/// RFC 8017 §3.2 asks only that `d < n` invert `e` modulo the LCM, which the exponent modulo
/// `(p - 1)(q - 1)` does.
#[test]
fn the_phi_based_exponent_is_accepted() {
    accepts::<RSA2048>(P_2048, Q_2048, E_2048, D_PHI_2048);
}

/// What is refused: `d + 1`, which inverts `e` modulo neither prime minus 1; `dP` and `dQ`,
/// which each invert it modulo one only; zero; and an exponent congruent to a valid one that is
/// not below `n`. Each is a `DecodingError`.
#[test]
fn what_is_not_a_private_exponent_is_refused() {
    let p = hex::decode(P_2048).unwrap();
    let q = hex::decode(Q_2048).unwrap();
    let sk =
        RSAPrivateComponents::<RSA2048>::from_be_primes(&p, &q, &E_2048.to_be_bytes()).unwrap();
    let mut d_plus_1 = modulus_width::<RSA2048>(D_2048);
    // The vector's d is odd, so adding 1 changes its last byte alone.
    assert_eq!(d_plus_1[255] & 1, 1);
    d_plus_1[255] += 1;
    let refused = [
        ("d + 1", d_plus_1),
        ("dP", modulus_width::<RSA2048>(DP_2048)),
        ("dQ", modulus_width::<RSA2048>(DQ_2048)),
        ("zero", Secret::<[u8; 256]>::new()),
        ("not below n", modulus_width::<RSA2048>(D_AT_OR_ABOVE_N_2048)),
    ];
    for (name, d) in refused {
        assert_eq!(
            sk.check_private_exponent_be(&d),
            Err(SignatureError::DecodingError("d is not a private exponent of the key pair")),
            "{name}"
        );
    }
}

/// A key that was never filled has no exponent to check against.
#[test]
fn checking_an_exponent_against_a_zeroized_key_is_refused() {
    let sk = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::zeroized();
    assert_eq!(
        sk.components().check_private_exponent_be(&modulus_width::<RSA2048>(D_2048)),
        Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );
}
