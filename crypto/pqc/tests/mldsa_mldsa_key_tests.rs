#[cfg(test)]
mod mldsa_key_tests {
    use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
    use bouncycastle_core::hazmat::do_hazardous_operations;
    use bouncycastle_core::hex;
    use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait, KeyType};
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::KeyPairFromSeed;
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_core::traits::{PrivateKey, PublicKey};
    use bouncycastle_core_test_framework::signature::TestFrameworkSignatureKeys;
    use bouncycastle_pqc::mldsa::{
        MLDSA44_PK_LEN, MLDSA44_SK_LEN, MLDSA65_PK_LEN, MLDSA65_SK_LEN, MLDSA87_PK_LEN,
        MLDSA87_SK_LEN,
    };
    use bouncycastle_pqc::mldsa::{
        MLDSA44PrivateKey, MLDSA44PrivateKeyExpanded, MLDSA44PublicKey, MLDSA44PublicKeyExpanded,
        MLDSA65PrivateKey, MLDSA65PrivateKeyExpanded, MLDSA65PublicKey, MLDSA65PublicKeyExpanded,
        MLDSA87PrivateKey, MLDSA87PrivateKeyExpanded, MLDSA87PublicKey, MLDSA87PublicKeyExpanded,
        MLDSAPrivateKeyTrait,
    };
    use bouncycastle_rng::DefaultRNG;

    #[test]
    fn core_framework_tests() {
        let tf = TestFrameworkSignatureKeys::new();

        tf.test_keys::<MLDSA44PublicKey, MLDSA44PrivateKey, MLDSA44_PK_LEN, MLDSA44_SK_LEN>(|| {
            MLDSA44PrivateKey::generate(&mut DefaultRNG::default())
        });
        tf.test_keys::<MLDSA65PublicKey, MLDSA65PrivateKey, MLDSA65_PK_LEN, MLDSA65_SK_LEN>(|| {
            MLDSA65PrivateKey::generate(&mut DefaultRNG::default())
        });
        tf.test_keys::<MLDSA87PublicKey, MLDSA87PrivateKey, MLDSA87_PK_LEN, MLDSA87_SK_LEN>(|| {
            MLDSA87PrivateKey::generate(&mut DefaultRNG::default())
        });
    }

    #[test]
    fn pk_from_sk() {
        /* MLDSA44 */
        let expected_sk_bytes: [u8; MLDSA44_SK_LEN] = hex::decode("d7b2b47254aae0db45e7930d4a98d2c97d8f1397d1789dafa17024b316e9bec939ce0f7f77f8db5644dcda366bfe4734bd95f435ff9a613aa54aa41c2c694c04329a07b1fabb48f52a309f11a1898f848e2322ffe623ec810db3bee33685854a88269da320d5120bfcfe89a18e30f7114d83aa404a646b6c997389860d12522ee0006e2384819186619b260d118664d4a62822184482402898146148a6614c4248a19208c2382951244808a125c2083108c47120140914836c18a78084106ec9c07022b56408b0610c070498124451886959004622932041062e42b64c01164914284c41a85180460a5116515a0820022244dc9849d13251e13065d3c08592a85112a1640039220946621cc70cd9086dd0062652408580443091062c50c80924c5841a966d4a982c99066da4443220a7645a326e11b57020926124138e04852c0a4872c8a051d3082a99208058242024074e59148810a46460c06de0b28d1b1909203422c024410943710a212061a2015222521b80809a340013934dd3322922170a9892691a14512027219cc02062a2814818691a854d8344695b2041031242cb184601a90d0c023183b0215a224ac89205d9906904306a4b064ad2b2011c404081423252327254a6405a18100c321292c2805212625c82280bb46c03428d53100c14010ee1365288842491020a63462620062911c228d0204802b36ca236095a8648cbb4618b4662c440821a890910024d24b24520122524c90588288cc9c04d5948220a276ec134644c90605b445082864943880443b28c603080a2882d84a46d8ca629d0c68442064689885100a98d01498de4380da4068dd3947142b26c1a84611ba32842b42808a0711ac531e0a04c013765242862142890091061d940221b3360090292d02481200408491844a3222d5c8844149808a446610195640b390a0c9450ca406ad2b220c0380182308e13b908918084148829c0189112350da02422e20406d9c2850428121cc989180272d24029c20812d8062a9994719bb8682384291a2289144511dc82445096450c4484c0b2049aa60543862c44326e88442120a84c9a3070e3b82d63268803254903438c48a809ca147253344e1243081ba704593022d99480e234228142129c302a9434266104452426281346094a326d11280918b82562281113410d41b21190844c8b1212a2c688c9c030220606d2188e848630904452128831d9207113c52843060e033060cca6845826524c88011ef72562c85ffa43acfa49217f2b172d7bbc14620e6d980a71aabbdf0c45e9a206ecb1423fee15decc17601300149d9223cd6e6c6e1fa8e41fc7c64938ab68905fd3dcda50d87082e7d0d71d1bc9b2b84c85523ca8fe6cad294adf83be15b108ff721d0cc87bc3dd3a7590184b0e845663a91fc9e1c3c53a61d867420b04f092355753bc65a06368fd41295fd09924132c6f91f67964c142674a725c343914c4cecf58c074bcaf4558c97bf7911e07aa6d0938f2ee2bb3c1a8c595d635e84342fdea01dc24b211ad2fc281cf77e59110c7abc54bf0c86d480b9be276471dc9d603cee98cfdab3e9fcfb703793560549ea4450fa7b33fb9169c44b4d25fb9c457f49791cd3da03eac96095813c105132ccda4e63e49228cd23d8a1f37856f142d93b90db09f82af89258c63aab8047a80c036c9357ea2046f8dc6354f0c5295f342bb417d3cfeb0b1fd33622c29e14cbbd92e1363c65ebd4504b7512329b9670e32e1b2c67a54e7f1a55f8b9f9ea04e8ca3a705e62a3c5e637374afb7aeb6ddea612cde28f01a202d7aa4e34722d27dd3f9b89894d019fd5d4d7119efe3723bba104cb8bb0981e074de3afe200daaaead826cc45f244dbf431afab34efbdf782474d2fd57118f646214934ed99cba3b003e8d67a3836f6f19fc41910ce5163ee3ae99eb84d514eb761e63684ea56f9791d2dd4aac6e6168b948c817f75a222acb0e8cdc03cc4afe8f67157e1a363b7faeff9f172b98913677c5a1dd085e9ee4c22052c1af58193116673dcd3bfc5f34b855dcc6c77885649e9e71f43d4aea0f4b72ca7eda0578ba13d31a658d2d060a9a66ff69ed1be7997a2fb1d2723d38f9bfabe18f8e7b3cda906e4e9b5e942c8eaeb296070ebfd364947a940cc978bed66b37749e6d5dcd7be8c494440e2b84cecfefb98c0bedfb3c41e3359d2cd7197fbe720c48aa6c6b6465c1ee63e3569c2adc744491370b7f7826fe0b77a1d19d64101d032b918106b42d2ef73747e5601fe4ba50f23ede521f031a817d15294a43722e8378784b6db0cf1ba9e8ae911d9201b9ce9cc3019c6f5c27cb98da26144b64225a7c932b30f761e78a2d59a1d8b83ec6344a2f6dd47e765706d00bf4a79a6a926c3ba91d812c8f2c797ab1796709e5d16856778293529f0286d015c3b5399619642a333e9e593d6e3f5353994208e9e6a332851d7f652522a928b917e27e2d6d42137dfe2ebfa6fb1c67b26c0254528685f7ebdbe315a68eaa2da769e8a9f42d3e60007c71330926b2c0012d83ead4e4fd1ed872ccd1972201d2b027f3545ac2d30cd78bc1d740feccbc6fc2a0446c6e30eac51f5a69098aa2d447f2085b4e4e4b92ccc26921d2de478518cd090ce267aea2d27ada57fd88b4976d89fb843cdccf49a76ca2679e6801bfa7fb031896fb50629704b9923936bb5dd385311121cadfb11995e59b73034cf67ed03ab813867648d025828087e949a9afd16b95d72d99b1edca257aac132ffb7a0709aed5a9c0ff05fb0f2bbf28409eed7b5f5801be964ced019e1cb7851d3851f10290674e19ffb008b301c4acf641a2bb14216e1d69cabf52b5ef227496b0f30799a855d117fad3744a6fa33503ea798b52ddd7ee5426609dbfcd3f0c13b164d6c051f7ed4a119719a712e388d328402081ff1354b554d2c237afed3b151c4ba8e9f4bdeb8499a3066e26bbc69e8af089dec71731d1dc529eab17ef7374734c0fe475494c83836bdd34a03b9bc89914716061bfb98ec6e61c3ed4438edcaf25243c647086b9ea7018b0d9a8a0b00cecb00abde2498d69c2336101a772cbe4f571523f51bd05882cdf358b849cc140aa1faf22423a12851ce0e33fd48975a4959fa5c5fe418c93908191ab6e741b77bfe02cbd698ee795c466d615619e6441382c6eac01834ee9ab73cea80bbe235c78da91bd79b6f82f899785d68700d393e675c2224d6b7a1ad21320495679adaed70167b50866713a53109db7b6f7d81304ecdfd83b319b1ef248306b45ad29e7ddcc863dac56048b5d69ea175011f7614c00a86a863cde1872a8932878b9ac7e1ac5bda4997b72064f0cd75f4c814e034de11acb9013cf7ea926b4e7eaace070c7ba2188efad2e431e1223d45dd05c4d8403c2e45cee6413ecbe7527e873e455c4e610a61839aacc0bd56d2483e78f298b66a478eb2f558cbafca86be847baeb02c5b216c8cd88fea4df249b09e670a20703abac24b0a91abc4a5646601442ba10becfd30993880051d07f56a05a9379e7a8e6befee3f22faa106398f7706006e42e9be1ef89d25c272f11a95095c587d713732284de9dbd3c7217b0689e21d8eb0ff69668").unwrap()
            .try_into().unwrap();
        let expected_pk_bytes: [u8; MLDSA44_PK_LEN] = hex::decode("d7b2b47254aae0db45e7930d4a98d2c97d8f1397d1789dafa17024b316e9bec94fc9946d42f19b79a7413bbaa33e7149cb42ed5115693ac041facb988adeb5fe0e1d8631184995b592c397d2294e2e14f90aa414ba3826899ac43f4cccacbc26e9a832b95118d5cb433cbef9660b00138e0817f61e762ca274c36ad554eb22aac1162e4ab01acba1e38c4efd8f80b65b333d0f72e55dfe71ce9c1ebb9889e7c56106c0fd73803a2aecfeafded7aa3cb2ceda54d12bd8cd36a78cf975943b47abd25e880ac452e5742ed1e8d1a82afa86e590c758c15ae4d2840d92bca1a5090f40496597fca7d8b9513f1a1bda6e950aaa98de467507d4a4f5a4f0599216582c3572f62eda8905ab3581670c4a02777a33e0ca7295fd8f4ff6d1a0a3a7683d65f5f5f7fc60da023e826c5f92144c02f7d1ba1075987553ea9367fcd76d990b7fa99cd45afdb8836d43e459f5187df058479709a01ea6835935fa70460990cd3dc1ba401ba94bab1dde41ac67ab3319dcaca06048d4c4eef27ee13a9c17d0538f430f2d642dc2415660de78877d8d8abc72523978c042e4285f4319846c44126242976844c10e556ba215b5a719e59d0c6b2a96d39859071fdcc2cde7524a7bedae54e85b318e854e8fe2b2f3edfac9719128270aafd1e5044c3a4fdafd9ff31f90784b8e8e4596144a0daf586511d3d9962b9ea95af197b4e5fc60f2b1ed15de3a5bef5f89bdc79d91051d9b2816e74fa54531efdc1cbe74d448857f476bcd58f21c0b653b3b76a4e076a6559a302718555cc63f74859aabab925f023861ca8cd0f7badb2871f67d55326d7451135ad45f4a1ba69118fbb2c8a30eec9392ef3f977066c9add5c710cc647b1514d217d958c7017c3e90fd20c04e674b90486e9370a31a001d32f473979e4906749e7e477fa0b74508f8a5f2378312b83c25bd388ca0b0fff7478baf42b71667edaac97c46b129643e586e5b055a0c211946d4f36e675bed5860fa042a315d9826164d6a9237c35a5fbf495490a5bd4df248b95c4aae7784b605673166ac4245b5b4b082a09e9323e62f2078c5b76783446defd736ad3a3702d49b089844900a61833397bc4419b30d7a97a0b387c1911474c4d41b53e32a977acb6f0ea75db65bb39e59e701e76957def6f2d44559c31a77122b5204e3b5c219f1688b14ed0bc0b801b3e6e82dcd43e9c0e9f41744cd9815bd1bc8820d8bb123f04facd1b1b685dd5a2b1b8dbbf3ed933670f095a180b4f192d08b10b8fabbdfcc2b24518e32eea0a5e0c904ca844780083f3b0cd2d0b8b6af67bc355b9494025dc7b0a78fa80e3a2dbfeb51328851d6078198e9493651ae787ec0251f922ba30e9f51df62a6d72784cf3dd205393176dfa324a512bd94970a36dd34a514a86791f0eb36f0145b09ab64651b4a0313b299611a2a1c48891627598768a3114060ba4443486df51522a1ce88b30985c216f8e6ed178dd567b304a0d4cafba882a28342f17a9aa26ae58db630083d2c358fdf566c3f5d62a428567bc9ea8ce95caa0f35474b0bfa8f339a250ab4dfcf2083be8eefbc1055e18fe15370eecb260566d83ff06b211aaec43ca29b54ccd00f8815a2465ef0b46515cc7e41f3124f09efff739309ab58b29a1459a00bce5038e938c9678f72eb0e4ee5fdaae66d9f8573fc97fc42b4959f4bf8b61d78433e86b0335d6e9191c4d8bf487b3905c108cfd6ac24b0ceb7dcb7cf51f84d0ed687b95eaeb1c533c06f0d97023d92a70825837b59ba6cb7d4e56b0a87c203862ae8f315ba5925e8edefa679369a2202766151f16a965f9f81ece76cc070b55869e4db9784cf05c830b3242c8312").unwrap()
            .try_into().unwrap();

        // Decode and re-encode the sk, make sure you get the same thing
        let expected_sk = MLDSA44PrivateKey::from_bytes(&expected_sk_bytes).unwrap();
        let sk_bytes = expected_sk.encode();
        assert_eq!(sk_bytes.len(), expected_sk_bytes.len());
        assert_eq!(sk_bytes, expected_sk_bytes.as_slice());

        // Decode and re-encode the pk, make sure you get the same thing
        let decoded_pk = MLDSA44PublicKey::from_bytes(&expected_pk_bytes).unwrap();
        let pk_bytes = decoded_pk.encode();
        assert_eq!(pk_bytes.len(), expected_pk_bytes.len());
        assert_eq!(pk_bytes, expected_pk_bytes.as_slice());

        // test re-deriving pk from sk
        let pk1 = expected_sk.derive_pk();
        assert_eq!(pk1, decoded_pk);
    }

    #[test]
    fn encode_decode() {
        let seed = KeyMaterial256::from_bytes_as_type(
            &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap(),
            KeyType::Seed,
        )
        .unwrap();

        let (pk1, sk1) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
        let pk1_bytes = pk1.encode();
        let sk1_bytes = sk1.encode();

        let (pk2, sk2) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
        let pk2_bytes = pk2.encode();
        assert_eq!(pk1_bytes, pk2_bytes);

        let sk2_bytes = sk2.encode();
        assert_eq!(sk1_bytes, sk2_bytes);

        // test encode_out
        let mut pk1_bytes_out = [0u8; MLDSA44_PK_LEN];
        let bytes_written = pk1.encode_out(&mut pk1_bytes_out);
        assert_eq!(bytes_written, MLDSA44_PK_LEN);

        let mut sk1_bytes_out = [0u8; MLDSA44_SK_LEN];
        let bytes_written = sk1.encode_out(&mut sk1_bytes_out);
        assert_eq!(bytes_written, MLDSA44_SK_LEN);

        assert_eq!(pk1_bytes, pk1_bytes_out);
        assert_eq!(sk1_bytes, sk1_bytes_out);

        /* Expanded keys borrow the plain key, whose encoding is theirs */

        let (pk1, sk1) = MLDSA65PrivateKey::from_seed(&seed).unwrap();
        let pk1_expanded = MLDSA65PublicKeyExpanded::from(&pk1);
        let sk1_expanded = MLDSA65PrivateKeyExpanded::from(&sk1);
        assert_eq!(pk1_expanded.key().encode(), pk1.encode());
        assert_eq!(sk1_expanded.key().encode(), sk1.encode());
    }

    #[test]
    fn seed() {
        let seed = KeyMaterial256::from_bytes_as_type(
            &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap(),
            KeyType::Seed,
        )
        .unwrap();

        // todo change mlkem to also hold the whole keymaterial?

        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();

        assert_eq!(sk.seed(), Some(&seed));

        // it'll reject a keyen with a seed too weak, and preserve the seed otherwise
        let mut seed128 = seed.clone();
        do_hazardous_operations(&mut seed128, |seed128| {
            seed128.set_security_strength(SecurityStrength::_128bit)
        })
        .unwrap();

        let mut seed192 = seed.clone();
        do_hazardous_operations(&mut seed192, |seed192| {
            seed192.set_security_strength(SecurityStrength::_192bit)
        })
        .unwrap();

        let mut seed256 = seed.clone();
        do_hazardous_operations(&mut seed256, |seed256| {
            seed256.set_security_strength(SecurityStrength::_256bit)
        })
        .unwrap();

        // MLDSA44
        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed128).unwrap();
        assert_eq!(sk.seed(), Some(&seed128));

        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed192).unwrap();
        assert_eq!(sk.seed(), Some(&seed192));

        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed256).unwrap();
        assert_eq!(sk.seed(), Some(&seed256));

        // MLDSA65
        match MLDSA65PrivateKey::from_seed(&seed128) {
            Err(SignatureError::KeyGenError(_)) => { /* good */ }
            _ => {
                panic!("unexpected error")
            }
        }

        let (_pk, sk) = MLDSA65PrivateKey::from_seed(&seed192).unwrap();
        assert_eq!(sk.seed(), Some(&seed192));

        let (_pk, sk) = MLDSA65PrivateKey::from_seed(&seed256).unwrap();
        assert_eq!(sk.seed(), Some(&seed256));

        // MLDSA87
        match MLDSA87PrivateKey::from_seed(&seed128) {
            Err(SignatureError::KeyGenError(_)) => { /* good */ }
            _ => {
                panic!("unexpected error")
            }
        }
        match MLDSA87PrivateKey::from_seed(&seed192) {
            Err(SignatureError::KeyGenError(_)) => { /* good */ }
            _ => {
                panic!("unexpected error")
            }
        }
        let (_pk, sk) = MLDSA87PrivateKey::from_seed(&seed256).unwrap();
        assert_eq!(sk.seed(), Some(&seed256));

        // now load a key from bytes so that it doesn't have a seed
        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
        let sk_bytes = sk.encode();
        let sk_no_seed = MLDSA44PrivateKey::from_bytes(&sk_bytes).unwrap();
        assert!(sk_no_seed.seed().is_none());

        /* Expanded key */
        let (_pk, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
        let sk_expanded = MLDSA44PrivateKeyExpanded::from(&sk);
        match sk_expanded.seed() {
            Some(s) => assert_eq!(s, &seed),
            None => panic!("Expected expanded key to have seed"),
        }

        // now try an expanded key that doesn't have a seed
        let sk_expanded_no_seed = MLDSA44PrivateKeyExpanded::from(&sk_no_seed);
        assert!(sk_expanded_no_seed.seed().is_none());
    }

    #[test]
    fn invalid_key_load() {
        // test loading a private key with coeffs that are out of range according to
        // FIPS 204: Algorithm 25 skDecode(𝑠𝑘)
        //  ▷ this may lie outside [−𝜂, 𝜂] if input is malformed

        // https://github.com/randombit/wycheproof-rs/blob/master/src/data/mldsa_65_sign_noseed_test.json#L667-L706
        //  "tcId": 56,
        //  "comment": "private key with s1 vector out of range",
        let invalid_sk = hex::decode("5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a36401c37f701d3534f2b12bb1cf025d76c2e28cf618c0dfe01eaeb99e89244bd9addfb0ea382be7fd5b84fc7a542da6df8018393c1cb4447cd8a57a2a4010ef668c892162120262656660577537620858306877288262032550153645008243057054217885086730253027718543115827673734834021026655848872507780160307120610653807615026121011654045584742242028050076212304644622036857780160574258268153175682380507728864805110378511663401100281288612604554431023467464318607638564716220174250501806756485253788101817760728110332166223400053388866140755703256378713651266251025143727143862156512628830358881868827351366230442135233067730826283313276701663806868606378477354802251542518664580001676813105243524037547434312857600076111675044534078713415665851221862481576565288714147773755146042124737138577158807552174524665527655475711031167755773405268058885826085172715016873355756131635087773263680176517822621475634868037374581758202262826405358827453764185573441285177646637046482664734215076273628557418472536417670624837714315770036225287425417545552835381262180632774576104156422128657852728607634888226030104476341211350275417301320538568576126854705873358535286252876730066607400671077451488287474673781057376755636736300351584316776077034760530472112026628657855477551476720662364873460023778603037564413774656371300714764330504086315152870325575220164151244123320758775702584254563302118684674181206428565763726336522613252227150246387837431861718613367336681068173381155570303618371877421018621034688423711364265326872170560016737288183135386051588605005575601562300482072351276338850813627300827045360182475734107841807172823405464035682762454727085134112788152668335867881603747747886438728275143456437138372534838423544772560485420373145867133245230318456430385001513766856401740560506632507806758013070578760882087560664118431087766457301152570784374156607668135523235127006508001844765168205625675515522851306463808170330288717426340542061017182525753272483381887050415385621873518551456220162640581837416542202384673046227788087360284411017141668004300724058448772845202481185421185106346558106858851458334352156853014853775434371558770778756562750800618155783837362317541122253861613131105617835532140332273154670126080050054821553732466882528661165754206308744168278778886451752026474481361880682130111255183607483727825030054507078150465157304487813686635646518564474314147540677352760104147038338840886546367137471653273322815730234801515416268273212123372142508026803610111663547542260815761245004581623328122653811435308228387031216118038527465681043658728857732880011211842720148824782314800256806645741246087368061875721027666682312103868210735466403846013883051130172662338686665824445442680428744316636068502645333342510762032110182576265825132061332306783484382753165436032405062768011781085432483762467688218557682520377778334416064410850584515378203731655448168158187085814234183301526115577255068758827451712316307151624186053783455822606128666687000188750627024377333667f9ea90a30bf9214ea584ea87d0dcf45fe8c7d03d54e169a64cbb64533f801d4563e1718d439e86f91e421b90b02f63a4d8bd005575dd0badba5388c48e8e3167d1bd314810fc2c529c220c89ef3d1bb549ef3410719e6ccb2e2c359296f20d9b717704b98ec5861d0b74786be357e3368ec11fd0783034abe1d432ae30fa38ea10775686453b73450bac84f76f2b525e6a9b937bae8a593bb3e1d8fa3f33a55c20864923a2274bf766c405e785113e5efb2d572369148be39e03835a05c904866719106c11eceaeb08eb553cda18be3f685a30223a16b09f4516ff5a3a28aabbcadf48a7ed7916227aa6b04ca899e157fd2fb1219671134ed555b9d8c63cf769d5b2277c43689e215dc1886440d25b0d51e42fe94cb5af18b316f7373251598dbbaa2c828fe8f90c3892b65f159b495c7b11c3a315eb1908df603f7264b41281a6f2c7abe75b76c45b9e9dcd563d0215c022a7870ba9a77c2756cf4b9ac44be1e89b8d58108211a89b33ce610abeeab2603a136a2cec9f4a2e3abf1200baedaa33c5ce3c68004a2c9e49399239fa73ca36f9f7c38aa3f5c774e5ebfd38a416411fbf9d6dc424f1d35cc36aca3ab5e57723ced977a4c36f6f2d52f2cdfbbbb60f8e8cbd875047159b83b997837b4ba6914ee408f5c63ea8168d8386ce4be6d58a52c0dcf7e36ce356d0493e79f13832ccfda167e87339881f22d5c04ef3180abb68bf385fd85a91f2bad501f8c11d18b111967f151e75b645fe6c6e9132ea9ebfb96bc015865dedcc03a80b689dd9884ca2b03b9c3c139765b085764290e77b6f98424677315e92f9fb581cb6322ad0a6104f5b99e646e43f40115dcf43304fa3ac29e4ab019dfb5f95b1d15ac6dc7285a77066ffeb17308e8d630fe0c66d63e7fa641de17c0f18814940e4d46855f421894be71bfb4688c74bde7c96748d412b3dd77f702216847cf997b9a6f25ed951b17c4d4939c30b6e1d703a74201bc7a962900dece72a038d69e0679016aa4d198615f37e484c953e773c2d813e74d73da6f291cb7a079c297f240f779ebd15a53e62cab45c98b2645b956e20549504c1edf3b96fd3e2dd50b69e0d8a6af3e286fd8df55f4623b9c5560a7e93e7341262de6c09f1ee74101f5ab2949254caa89f43a268e86a790941e90ba460fef076e7cfb16f33ec06d5fbe61bb8d407f7a14edc7ef1bb61d9130d51559b484f7214018c97a875e87d76f96879d48486193b94553f6386ee0f0581f0e8d4f894b66f7e859f7857e089a76bcc3c7ccfc1c623c9f552579afad69bd87d050a38b860c4d8a5dd9dbeb9dcf2e2a0a21051dbdd3ee12de710cd6ab69ac26c4d97ddf5c503a7f2358995da75953841630e70ace374e03371cb1987259eb2d9fb19e28c5a46bc0e247103f9ded74fc99171a732dcc9836040389b7db854bad92c95e64d383c53324b32287f7dfd582854d218c261f49fb32aa6338d590abe900bd5f75b9db18624ae6b725bb1567226c85f5cbe59663d46e6cec63e1e11db91fecae53cbba9e45ec3f5b1b7750cddb93c41f86eae0f30d760e07980bc7e25f8c333b9153d510e5c1b92b6468a6ba76202e87c73087660adf1145f99dd5742639e034c63f235375f12a07283e2b0547ae90199eae17333c58f5af5e03e9f2e34d3752e763b618045eca78b845253a31005fb886872b30fb1c3949db436853a55753f8e427227fae92e30c3c6ba8c061da52b63410c880ae255df765742821e0236e7c5b582bf922deb404c5f7961557b150eef668b04baf50c3a2d3e21f7b942d4bf9dae3c25bd81a9ae3a0d76fe1ce0998c310cd936597ae1e178f99df6adb7b46c08a909dc51919d12dc2cde5a7d55ebb442f1f58ea53bf92a92a2e13e9917447ec09da24fc7499c5a140754d443e947338d7723c2e89c620a55650c630e63ef3d732b68b79debfce10db8a52d9f325e2c6df03e9ba4604bf928f01ece3f26ce8bca0e152c33172f065869918fdc70866823809a228993ca4282d05cfc1dc40adb514f68e5645fa7ab51109eaa2a16b60097c83beb377b5366fc564ef77ff33daa536d9bf0bdbc8f4c8eb31f1f241ed65a5ec257d0aaa689b7b7dc2b3145381165ba0e3e13860cfeeffbb295f0be75536d2a9d60ab9ddf9c2759d49de5a518c23f43f8fcdaa0e861e3f1bd0ee0fa8b4993516d111b7da0acac70fcbcbb5edd6944cfcc320f7371545ef4f79732bd215ff8db228bbd801609af01cd2aec750e13d573b6941a0dc41eb11aa9c8cc3f734c28738c7337e13754e3a3d5a378918b308fa305719b89632623daaa38c44d740d22e7f3b943acf23a7d9e416bfe75c865a363cbad9066f2b364cabccd7d25d1d4f05474594c5730918e23f2f7df47f04c5ab2a21830ef70d4340399e46deed555b0f1362fc4200ede6cd6b15c4c951bdfa98f3bc69867d884f44d70d2c8c333dbbde59208d29937603777b2fb97d0a9117202f972cb03d0752ef69fc72a4a63d63b889e83d47a190889ec5a2b543ffe04b0f51e232ebc8cd1c42a8412e1e468d9db1c80d69cd41132dbc1ae272ce5f2a53af70836025eebb061db84d10b5700959e1d79fbbcf94e95b82b7f652d8a785b0c347d0dfc74d78acfcb97352dbb69e8e02b2034d3566bd3088d782b01b980c8da9166caffdb68dc0a4ea0b67187ba124058236ff727a4f15b16361168a3816a9b084114443da01ac1ff83e754047a025f42861ed697a799db164d32748b74a3bc5112e7b14c7a7fba184278a4daf17982ca8b30f6325b69f7d6e9b191b6c54766825fdc50d03218c9a00f89c6bb9e0fbee658a68fb40f60a88cf673303326f92909e23672e8aaba8670d16c498cdac10cb7f1942df44890e4ec29be4ee7d1e8d87d42639239a6cc9cef7c70c0aed3057d9204795b3aacd78699422c69b10e77285a51c0241f37ea3cc251bcf8c2c3478344714a6862e2cfd5a16127f2a14b92788fa6f3d9e64525c8afae9d383c09d286be154a4b9d533fe7cea43e7bff797d7247a8cbf9345f1b25fdcd9567363d23b1d4e49d10a228e5f0fb1c4750b406df731daaeeb5b6a02c795e6d9fff553271031ecbdc2c4849fee22ec26fa2cbc5dcf354e7938824949ffd01d5ac45fc71fa7c75de411d023060e79725cd46e6064b5d27056d45687632952a6cf9ffe773559acaf265c9fb92f7fd348cdd21b0334493e5aa92b1012e2067760b6beee9bd3922a436aa2c218f2eab0992b1a654663befbb0559fdb9d6750121128d5cacc8e8bfd6e99d37cb1944f578cfe516a10c584f5833af9a6f895e77a433b5a7c997bb4aca1d5e8fa5aba5f876c49be22e2a200b0ef206655d3a0d440874d117adb20fbea3c4880682480e6ec0ec0df50b64f1222fe0e80524861bd03fe1990a8a014ffa43fd6cd1c0e046fd7be1eb981f9312fa72e3a3259dbe4e71c66318a6573ae1bcea28a37fd2ea38542078150937a2371efc3aab7a7b75d7ad6902f30c5f36e3c271935e96825261ae9340df4f3d2c36c743d08406a").unwrap();

        match MLDSA65PrivateKey::from_bytes(invalid_sk.as_slice()) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }

        // https://github.com/randombit/wycheproof-rs/blob/master/src/data/mldsa_65_sign_noseed_test.json#L689
        //  "tcId": 57,
        //  "comment": "private key with s2 vector out of range",
        let invalid_sk = hex::decode("5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a364bef2114db20c23e2612e09ff08803f1370dfec0fe7baf7caa0b136307c4c5e28d66131588fd95ef62f045ce5f9fc97fb325a615633cd8b3750e0a59af4ee68b585216212026265666057753762085830687728826203255015364500824305705421788508673025302771854311582767373483402102665584887250778016030712061065380761502612101165404558474224202805007621230464462203685778016057425826815317568238050772886480511037851166340110028128861260455443102346746431860763856471622017425050180675648525378810181776072811033216622340005338886614075570325637871365126625102514372714386215651262883035888186882735136623044213523306773082628331327670166380686860637847735480225154251866458000167681310524352403754743431285760007611167504453407871341566585122186248157656528871414777375514604212473713857715880755217452466552765547571103116775577340526805888582608517271501687335575613163508777326368017651782262147563486803737458175820226282640535882745376418557344128517764663704648266473421507627362855741847253641767062483771431577003622528742541754555283538126218063277457610415642212865785272860763488822603010447634121135027541730132053856857612685470587335853528625287673006660740067107745148828747467378105737675563673630035158431677607703476053047211202662865785547755147672066236487346002377860303756441377465637130071476433050408631515287032557522016415124412332075877570258425456330211868467418120642856576372633652261325222715024638783743186171861336733698106817338115557030361837187742101862103468842371136426532687217056001673728818313538605158860500557560156230048207235127633885081362730082704536018247573410784180717282340546403568276245472708513411278815266833586788160374774788643872827514345643713837253483842354477256048542037314586713324523031845643038500151376685640174056050663250780675801307057876088208756066411843108776645730115257078437415660766813552323512700650800184476516820562567551552285130646380817033028871742634054206101718252575327248338188705041538562187351855145622016264058183741654220238467304622778808736028441101714166800430072405844877284520248118542118510634655810685885145833435215685301485377543437155877077875656275080061815578383736231754112225386161313110561783553214033227315467012608005005482155373246688252866116575420630874416827877888645175202647448136188068213011125518360748372782503005450707815046515730448781368663564651856447431414754067735276010414703833884088654636713747165327332281573023480151541626827321212337214250802680361011166354754226081576124500458162332812265381143530822838703121611803852746568104365872885773288001121184272014882478231480025680664574124608736806187572102766668231210386821073546640384601388305113017266233868666582444544268042874431663606850264533334251076203211018257626582513206133230678348438275316543603240506276801178108543248376246768821855768252037777833441606441085058451537820373165544816815818708581423418330152611557725506875882745171231630715162418605378345582260612866668700018875062702437733366cf5b335379c2528de2db3c7486bee132f92e34b325eb2b474e238581051d098eb8130998a5d0ce7e8ed551a204eb0dec3e53a53025fae317c1d973a27609d5bfc3fdbe6360bd155f107108c4a5971d913a3615b28caa60b7ddc27135a14608d2f43646126402f3f591e175ee4c34f142d7c2332c6ade52ffc31095a5b4e23ed5b63dc4dc9d05496c4bf49b308f526b447e5601d98a3a111c62d349af190cc96275fa4665f1aa379ac393ccab3f5ff0d05ad217bb0a8f69eebc1aedd7dc219668f9742e1e8a2862e620bc60b06ec7700fa9060655a892f183e70f29f6d188d8b1aabc090b8c4ef967d6ea350d65fc02ef4d6f062c3c0421794ec261f42d93d6f12eac55f5803518def6b936c27e1516e547bbed41e86cb23708bd941f0c75d272a1b4c8d09164c99e3330142170c403164419b916f956e80928990ff35b52c5b09f4cb1635d212d912126592f2f73770c759b93bebf89b65d0efcede2d29324c9170a716b93ef99536714b7f5cda111499dbafafd5412efeb291f874f0401f52616fd6eb04ab7d4df4b69322ccdef1a0a5a35cb365d5b0b02d1e5c78a9e1fcf1c02426add4bea769eab6f5ad19358ebe3e6c45603fb5d056ffb4474984b7942ef2c03b3e2b2fd000556ffd1ccfdd874f5628809bd39e396e172b3b1316f77b7e11290a0c584a148ef9575e7de4547a680808a0f09e604b7231e4d627995be092d61141b874fd03da36a8933ce3a1262099097806fe9b9a0fba7b16a0343f3e76e69ae9d91f68963c4b48f9c7bac411600ce4dbf87b295de39bd819dc632fa45e3943810cc231a4b285101797f2b6d4f08ccb33daa67eb92d632eae427c63426664226ded96652d32c9b18c25c421db3b0984aebd8289e248dedc4903297df22783366de4b71cec53c308e394225042017b7f92688204ed6bc8b0c5f34011ae3335079eea47f617563498be1205166bd3a1c7bd8110d9e6503a0dc72fd550de1acf401dcfa212ddb3790bc61f04e4df9fa0112d977779f6dea4333a19749e17bb70ec8a7a18ef4373ef131d89b3f77182fda0c9f98b7a614967a0708938f2288feafd89d19a1f542606874f2eba5a0b7582b5506ec9d907b50dcbe0edf55f32a22ac3a62dc906976ed327d530c67103b5aae417a1d9dbd4538772daec64891b90e913bba087f7b1cfb8dab9a0cb95a19bad82ae6c34102cfb34f783dcb78308509325fcad64d301b59a50f7eb1337b279fd39fbf2062a314d56b1ac8d809997dbc094201a0ba7e46d2c79efef3b2f738c534083edd16c41d2d0fec673c1f15e9c3f996e830ec248f9f27049cb276c59920bf690caa54a8ca5d012a004e1aa12ee181b9df54a2688aeb38a7194b64c4be3adf2392b7ab5fc3de1a29576dc9c70060bbb633d4af5e890c6c6f7567c6cb17cfe14f75d8eaf1a303393b68520d88705b6797a78e991d01735c715d5b93f5231d04b662cd949677385415e210fae274f454cdec9081222cef1defb7818ffd1640d55cfab872718786f26fde1d00ff1192060e5d67769246693eaf49d88f75a9910a83888b40ca630fb3af98d1c1c268dd5e16f7b8e501bfb2fab98129e09439eb3fe7a6356c1c1c3019568a0dd341125536d8006a23003f1557fa1cbede1a78c046bb91b00e3f350019b7995864734c0dbdeca44de7afc847102e270d880b6ea6d01e5903228e7c7ce66ca0e1d94b6cccab8dc3c90ca168ab8a131cd9160b515382f9a667b54365cefd27006f0edb52b8dfc61237cec28e31e3e8aa8e2a1882c13d3910ef0fe61511ff5d230eff4bb990ed7f471cb5351e88d780d74686097c1c32eb8e918fb07242aafbd52f3c584a7f669fbb6d71e01ae12d5f21824bb5fd1e4812d7cb93519f62fb9bb3d7dc2eed33bc85107edb0618fb01bc38ff89f3de70d39a602b2b21413bbb55f1541eb9d4b6a997e10eff77c759e5565353dfbaedc2942053ab72c64c9bcdf22cc3f99d5130fb4b55eada0fe8b69368af8d83282f3bd2a9686b18d0682184b48ee0a0a76b1464a31b37acf8dde3a295a3ab293907fb4dd5a6703c765926e23fc58bedd769d427c1b73e0a6e5d9f21a5df54292187b9d32a2ead8b9f91540efb7e98a390f76c1ef40e9fdf9253193d5318e1092d104a7312ccad9e2fd5c9c5214ea4626d429c389dfc931333181b931e5ea723e34034a0282174ff89130533c1e6284a99f6a01e376cbb79a136cbae3bcba43fdf94616ac206a4deb4ede69a2c126854cf9a7dd351c5290951893ce6bddd3a97faa51f0807693ffaa6ab7c7a1af39883d78b8600651d2709f9c01c73d62750d7d8729fc5b410fecfa3147cd06e8a8e453929e22a1b4e6c3b5909bdb605d1b52a107812f37b0ad7f875162c403600f19f6c9181977d2e1670e7364b8184c5c61508f5c6903925bffe36b605300584e251383c859a72908260ca1a78f611364a80fad6387aa3b71ecfe175a2bb9eb8c4c801eea2a82d90f4a5483e0abe46f541042dcd4157e94e2865993b9fc45f257cffbcfa6228fee327463adab4299143e6b175065cb93cbc21b2ba4efe06dcba5477d4de623b221b435ed0d5100526393e0cd1d1c6b200277ce8f7f020f79e5119f85643d4089217db311d76ed9bb3576b6ac21f118af5c9c5bdeb9487014b5fcef89a14b5f85c3e9416a5d333e7a501199c55f388b157bb89adda91a5bc39d212b3526af5c5e7115c2419d6a92db81b5c8811b16fbb66ff09f52879b4f96aa412d768a53fc11d9651844f5e7ce16bef00da7c2d8a1ec61fa3daffeed9b4d0ec314cace4f38ca12911e9c71f63f4ecb877bed1b95ddc57872ea136d786414038834d9d00929f9c40f0e74273e2fd55d331f1b61370d8a0ef0dd212525158fcd4e0b7e6d8c3f1b367cd6395337c751d35e8d528908d7f92cb7baf384577e9902eba8b2d1c50c440dc18135e6ceaf16093e810725437c8c118c2ea9d09bed3f71a38c95f7baa0822b25f662d0709783ed0e725bdb9ccf936bf66c4a660ee6ef5f9c1a0e0227582a1a304070b286806ba772c8f1fce8ec5eb7a8735e8d15b8261d8852ec913816cfd739475d1412fef0e5a85756385a9626fee1f4927aa227ac930db6ade1da75b6752c1191ed766fe9cee652c0d34f96a5cd596b96da30a841177307d32cf375066c0f56478a3cd87653d13c010793f6912abba2c2bd53c547fb5992ea521f4c59dfe955545aec832833e6a4b51f745b1d6677947bb6492e991a2ba411d74a5e67faac65d8e9f451374987d21f17fe15f99856173760ec4692d52bb1bd51fbeb29302bc09009279272bec9141aa2444ad020ffa416fa35943c423c00261d54770074f78dfd640cade82f9e7280b9c4ec3f8bcbc63a2286b5ede8e21a06b1c251b525d1f41febc0dce86225b0edd6de59d768df541127649759de213d1a84dd0b03eec32006758b069c1e0a21121a15c706263fb3e53d6f37d04c77e35c9fd70541b2d5ad0dcc826c143fcd1076319108007a9dab1d6be5e0ecd59d609058132").unwrap();

        match MLDSA65PrivateKey::from_bytes(invalid_sk.as_slice()) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }

        // We do not need to test out-of-range public keys because FIPS 204 Alg 23 pkDecode() states
        // that SimpleBitUnpack() will always return a result in range.

        // key is wrong length

        let (pk, sk) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        // too small
        let pk_bytes = pk.encode();
        let sk_bytes = sk.encode();
        match MLDSA65PublicKey::from_bytes(&pk_bytes[..MLDSA65_PK_LEN - 1]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }
        match MLDSA65PrivateKey::from_bytes(&sk_bytes[..MLDSA65_SK_LEN - 1]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }

        // too big
        let mut pk_bytes_big = [1u8; MLDSA65_PK_LEN + 1];
        pk_bytes_big[..MLDSA65_PK_LEN].copy_from_slice(&pk_bytes);

        let mut sk_bytes_big = [1u8; MLDSA65_SK_LEN + 1];
        sk_bytes_big[..MLDSA65_SK_LEN].copy_from_slice(&sk_bytes);

        match MLDSA65PublicKey::from_bytes(&pk_bytes_big) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }
        match MLDSA65PrivateKey::from_bytes(&sk_bytes_big) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        }
    }

    #[test]
    fn test_eq() {
        // MLDSA-44
        {
            let (pk, sk) = MLDSA44PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

            // basic equality checks
            assert_eq!(pk, pk);
            assert_eq!(pk, pk.clone());
            assert_eq!(pk, MLDSA44PublicKey::from_bytes(&pk.encode()).unwrap());

            assert_eq!(sk, sk);
            assert_eq!(sk, sk.clone());
            assert_eq!(sk, MLDSA44PrivateKey::from_bytes(&sk.encode()).unwrap());

            let mut sk_bytes = [0u8; MLDSA44_SK_LEN];
            sk.encode_out(&mut sk_bytes);
            assert_eq!(sk_bytes, sk.encode());

            // inequality checks
            let mut bytes = pk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(pk, MLDSA44PublicKey::from_bytes(&bytes).unwrap());

            let mut bytes = sk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(sk, MLDSA44PrivateKey::from_bytes(&bytes).unwrap());
        }

        // MLDSA-65
        mldsa65();
        fn mldsa65() {
            let (pk, sk) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

            // basic equality checks
            assert_eq!(pk, pk);
            assert_eq!(pk, pk.clone());
            assert_eq!(pk, MLDSA65PublicKey::from_bytes(&pk.encode()).unwrap());

            assert_eq!(sk, sk);
            assert_eq!(sk, sk.clone());
            assert_eq!(sk, MLDSA65PrivateKey::from_bytes(&sk.encode()).unwrap());

            // inequality checks
            let mut bytes = pk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(pk, MLDSA65PublicKey::from_bytes(&bytes).unwrap());

            let mut bytes = sk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(sk, MLDSA65PrivateKey::from_bytes(&bytes).unwrap());
        }

        // MLDSA-87
        mldsa87();
        fn mldsa87() {
            let (pk, sk) = MLDSA87PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

            // basic equality checks
            assert_eq!(pk, pk);
            assert_eq!(pk, pk.clone());
            assert_eq!(pk, MLDSA87PublicKey::from_bytes(&pk.encode()).unwrap());

            assert_eq!(sk, sk);
            assert_eq!(sk, sk.clone());
            assert_eq!(sk, MLDSA87PrivateKey::from_bytes(&sk.encode()).unwrap());

            // inequality checks
            let mut bytes = pk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(pk, MLDSA87PublicKey::from_bytes(&bytes).unwrap());

            let mut bytes = sk.encode();
            bytes[17] ^= 0x01;
            assert_ne!(sk, MLDSA87PrivateKey::from_bytes(&bytes).unwrap());
        }

        /* Expanded keys */
        expanded_keys();
        fn expanded_keys() {
            let (pk, sk) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
            let pk_expanded = MLDSA65PublicKeyExpanded::from(&pk);
            let sk_expanded = MLDSA65PrivateKeyExpanded::from(&sk);

            // basic equality checks: an expansion equals itself, its clone, and another
            // expansion of the same key, and exposes the key it borrows
            assert_eq!(pk_expanded, pk_expanded);
            assert_eq!(pk_expanded, pk_expanded.clone());
            assert_eq!(pk_expanded, MLDSA65PublicKeyExpanded::from(&pk));
            assert_eq!(pk_expanded.key(), &pk);

            assert_eq!(sk_expanded, sk_expanded);
            assert_eq!(sk_expanded, sk_expanded.clone());
            assert_eq!(sk_expanded, MLDSA65PrivateKeyExpanded::from(&sk));
            assert_eq!(sk_expanded.key(), &sk);

            // inequality checks
            let mut bytes = pk.encode();
            bytes[17] ^= 0x01;
            let other_pk = MLDSA65PublicKey::from_bytes(&bytes).unwrap();
            assert_ne!(pk_expanded, MLDSA65PublicKeyExpanded::from(&other_pk));

            let mut bytes = sk.encode();
            bytes[17] ^= 0x01;
            let other_sk = MLDSA65PrivateKey::from_bytes(&bytes).unwrap();
            assert_ne!(sk_expanded, MLDSA65PrivateKeyExpanded::from(&other_sk));
        }
    }

    /// Tests that no private data is displayed
    #[test]
    fn test_display() {
        let (pk44, sk44) = MLDSA44PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let (pk65, sk65) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let (pk87, sk87) = MLDSA87PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

        /*** MLDSAPublicKey ***/
        // fmt

        let pk_str = format!("{}", pk44);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-44, pub_key_hash (tr):"));

        let pk_str = format!("{}", pk65);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-65, pub_key_hash (tr):"));

        let pk_str = format!("{}", pk87);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-87, pub_key_hash (tr):"));

        // debug
        let pk_str = format!("{:?}", pk44);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-44, pub_key_hash (tr):"));

        let pk_str = format!("{:?}", pk65);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-65, pub_key_hash (tr):"));

        let pk_str = format!("{:?}", pk87);
        assert!(pk_str.contains("MLDSAPublicKey { alg: ML-DSA-87, pub_key_hash (tr):"));

        /*** MLDSAPrivateKey ***/
        // fmt
        let sk_str = format!("{}", sk44);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-44, pub_key_hash (tr):"));

        let sk_str = format!("{}", sk65);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-65, pub_key_hash (tr):"));

        let sk_str = format!("{}", sk87);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-87, pub_key_hash (tr):"));

        // debug
        let sk_str = format!("{:?}", sk44);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-44, pub_key_hash (tr):"));

        let sk_str = format!("{:?}", sk65);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-65, pub_key_hash (tr):"));

        let sk_str = format!("{:?}", sk87);
        assert!(sk_str.contains("MLDSAPrivateKey { alg: ML-DSA-87, pub_key_hash (tr):"));

        /*** MLDSAPublicKeyExpanded ***/
        let pk44_expanded = MLDSA44PublicKeyExpanded::from(&pk44);
        let pk65_expanded = MLDSA65PublicKeyExpanded::from(&pk65);
        let pk87_expanded = MLDSA87PublicKeyExpanded::from(&pk87);

        let sk44_expanded = MLDSA44PrivateKeyExpanded::from(&sk44);
        let sk65_expanded = MLDSA65PrivateKeyExpanded::from(&sk65);
        let sk87_expanded = MLDSA87PrivateKeyExpanded::from(&sk87);

        // fmt

        let pk_str = format!("{}", pk44_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-44, pub_key_hash (tr):"));

        let pk_str = format!("{}", pk65_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-65, pub_key_hash (tr):"));

        let pk_str = format!("{}", pk87_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-87, pub_key_hash (tr):"));

        // debug
        let pk_str = format!("{:?}", pk44_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-44, pub_key_hash (tr):"));

        let pk_str = format!("{:?}", pk65_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-65, pub_key_hash (tr):"));

        let pk_str = format!("{:?}", pk87_expanded);
        assert!(pk_str.contains("MLDSAPublicKeyExpanded { alg: ML-DSA-87, pub_key_hash (tr):"));

        /*** MLDSAPrivateKey ***/
        // fmt
        let sk_str = format!("{}", sk44_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-44, pub_key_hash (tr):"));

        let sk_str = format!("{}", sk65_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-65, pub_key_hash (tr):"));

        let sk_str = format!("{}", sk87_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-87, pub_key_hash (tr):"));

        // debug
        let sk_str = format!("{:?}", sk44_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-44, pub_key_hash (tr):"));

        let sk_str = format!("{:?}", sk65_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-65, pub_key_hash (tr):"));

        let sk_str = format!("{:?}", sk87_expanded);
        assert!(sk_str.contains("MLDSAPrivateKeyExpanded { alg: ML-DSA-87, pub_key_hash (tr):"));
    }
}
