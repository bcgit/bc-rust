#[cfg(test)]
mod mlkem_key_tests {
    use bouncycastle_core::errors::KeyDecodingError;
    use bouncycastle_core::hex;
    use bouncycastle_core::key_material::{KeyMaterial512, KeyMaterialTrait, KeyType};
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::KeyPairFromSeed;
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_core::traits::{PrivateKey, PublicKey};

    use bouncycastle_pqc::mlkem::{
        MLKEM512_PK_LEN, MLKEM512_SK_LEN, MLKEM512PrivateKeyExpanded, MLKEM512PublicKeyExpanded,
        MLKEM768_PK_LEN, MLKEM768_SK_LEN, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN, MLKEMPrivateKeyTrait,
        MLKEMPublicKeyTrait,
    };
    use bouncycastle_pqc::mlkem::{
        MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768PrivateKey, MLKEM768PublicKey,
        MLKEM1024PrivateKey, MLKEM1024PublicKey,
    };
    use bouncycastle_rng::DefaultRNG;

    /// The expanded keys through the same suite as the keys they are made from.
    #[test]
    fn core_framework_tests_expanded_keys() {
        use bouncycastle_core_test_framework::kem::TestFrameworkKEMKeys;
        use bouncycastle_pqc::mlkem::{
            MLKEM768PrivateKeyExpanded, MLKEM768PublicKeyExpanded, MLKEM1024PrivateKeyExpanded,
            MLKEM1024PublicKeyExpanded,
        };

        let tf = TestFrameworkKEMKeys::new();

        tf.test_keys::<MLKEM512PublicKeyExpanded, MLKEM512PrivateKeyExpanded, MLKEM512_PK_LEN, MLKEM512_SK_LEN>(
            || {
                let (pk, sk) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default())?;
                Ok(((&pk).into(), (&sk).into()))
            },
        );

        tf.test_keys::<MLKEM768PublicKeyExpanded, MLKEM768PrivateKeyExpanded, MLKEM768_PK_LEN, MLKEM768_SK_LEN>(
            || {
                let (pk, sk) = MLKEM768PrivateKey::generate(&mut DefaultRNG::default())?;
                Ok(((&pk).into(), (&sk).into()))
            },
        );

        tf.test_keys::<MLKEM1024PublicKeyExpanded, MLKEM1024PrivateKeyExpanded, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN>(
            || {
                let (pk, sk) = MLKEM1024PrivateKey::generate(&mut DefaultRNG::default())?;
                Ok(((&pk).into(), (&sk).into()))
            },
        );
    }

    #[test]
    fn core_framework_tests() {
        use bouncycastle_core_test_framework::kem::TestFrameworkKEMKeys;

        let tf = TestFrameworkKEMKeys::new();

        tf.test_keys::<MLKEM512PublicKey, MLKEM512PrivateKey, MLKEM512_PK_LEN, MLKEM512_SK_LEN>(
            || MLKEM512PrivateKey::generate(&mut DefaultRNG::default()),
        );
        tf.test_keys::<MLKEM768PublicKey, MLKEM768PrivateKey, MLKEM768_PK_LEN, MLKEM768_SK_LEN>(
            || MLKEM768PrivateKey::generate(&mut DefaultRNG::default()),
        );
        tf.test_keys::<MLKEM1024PublicKey, MLKEM1024PrivateKey, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN>(|| MLKEM1024PrivateKey::generate(&mut DefaultRNG::default()));
    }

    #[test]
    fn pk_from_sk() {
        /* MLDSA44 */
        let expected_sk_bytes: [u8; MLKEM512_SK_LEN] = hex::decode("70554fd436344f2785b1b3b1bac184b6679003336c26f15a7de878c4825c6be03f3c4a480f75b7486aad31d3a00518623fd207ab528dd62721495835ae0062c367b74a71baf10aad0e8a2902076be31348beb15ccc0957cdebb4aff226756bbc601b6568ab784acbaeb34702f0f86a26202118b22b23f83558776c79c14dba983379c803e0dcc3160a11757030e69c6919798d81eb698a9a4483a99e5a5cb2c31c9a661799f3cc89c790706ea041629045d42a83aed88860e394c69187e2105d28cc14ec393592d67dd00aa43fe8b4eae4414002866b5c713c6a8d7d16cf78b819d6f12e9e5a74233908f0b15e3c4ba8329c5cdda55c84928e3aa8063e5aa9676403f91735b11010c7f593091364dc86445bc804840a9a21724212469f8a7b0ce0ac698eb86cad39a7f4824d9a5163aac21ee6808b053c8a3facb0b6744b5262bbcb26a43f664c8732b64cfc7acf099605f41c796060976ac433833fe00343fb1828300a424741116e4b45bb276ea81129a0db4c6e60bce611101e8c625474925e0222679308a3e7708d1972a7b423eb232851c36d2ed53d3ed3bb7500637061a5dc2292fa1c466c07354683328bec2c1ed2cb5c99b78eca0969038cf7c34dd118724e31cae086206b34302b520f5d177aded5b3cce02acce808ea26bcc072625fdb93f17458a5fc1d4da394380a1f57e9cc66109438a075f0d2813fcc4a199cc76db3823f270b0061594192940411a37ffbafae2c150165cec5c6bf73c595fb92cd15312607da070778652bd9944bc48bc7d1a534338bad0bad6656c5d502ce7850ab1587244eeb58f439ab5e08574a718c8aac3d77c798bba1542733be73448f23fb70c0e5353a27c88322c5218493afbb38086434d6d60a56ba887dd498c3ab26a0870993815aa6a40975f218adca1582d64ffc8652fbb3a9a6fbc304f91945fa4aaef2878fd715df70113d2379f44886f812c83ff2b719a69e1ec74ae4b15accd3aed5a53ce76a7b0982471633b973cb40a1a0015d0a424fa11a479c023017436d2a2900e993eb5a0a067400c7f4aadf201fc4fa31264a63bae95cc8d65c3995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26c82f101ff648063b376e2bb6c5b7455f655a50c2feadade150efa0e0e6f365aea202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").unwrap()
            .try_into().unwrap();
        let expected_pk_bytes: [u8; MLKEM512_PK_LEN] = hex::decode("3995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26c").unwrap()
            .try_into().unwrap();

        // Decode and re-encode the sk, ensure the output is the same
        let sk = MLKEM512PrivateKey::from_bytes(&expected_sk_bytes).unwrap();
        let sk_bytes = sk.encode();
        assert_eq!(sk_bytes.len(), expected_sk_bytes.len());
        assert_eq!(sk_bytes, expected_sk_bytes.as_slice());

        // Decode and re-encode the pk, ensure the output is the same
        let decoded_pk = MLKEM512PublicKey::from_bytes(&expected_pk_bytes).unwrap();
        let pk_bytes = decoded_pk.encode();
        assert_eq!(pk_bytes.len(), expected_pk_bytes.len());
        assert_eq!(pk_bytes, expected_pk_bytes.as_slice());

        // test re-deriving pk from sk;
        assert_eq!(*sk.pk().unwrap(), decoded_pk);
    }

    #[test]
    fn test_ek_hash() {
        // three separate tests here:
        // 1) whether it calculates H(ek) properly from a public key
        // 2) whether it calculates H(ek) properly from a private key
        // 3) whether it rejects a private key if the H(ek) is wrong

        let seed = KeyMaterial512::from_bytes_as_type(
            &hex::decode(
                "000102030405060708090a0b0c0d0e0f
                101112131415161718191a1b1c1d1e1f
                202122232425262728292a2b2c2d2e2f
                303132333435363738393a3b3c3d3e3f",
            )
            .unwrap(),
            KeyType::Seed,
        )
        .unwrap();
        let (pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();

        // generation of KAT
        // let h_ek = pk.compute_hash();
        // println!("H(ek) for public key: {}", hex::encode(h_ek));
        let expected_h_ek: [u8; 32] =
            hex::decode("82f101ff648063b376e2bb6c5b7455f655a50c2feadade150efa0e0e6f365aea")
                .unwrap()
                .try_into()
                .unwrap();

        // 1) test whether it calculates H(ek) properly from a public key
        assert_eq!(pk.compute_hash(), expected_h_ek);
        // 2) test whether it calculates H(ek) properly from a private key
        assert_eq!(sk.pk_hash(), &expected_h_ek);

        // 3) test whether it rejects a private key if the H(ek) is wrong
        let mut sk_bytes: [u8; MLKEM512_SK_LEN] = sk.encode();
        // h is:
        // dk[768𝑘 + 32 ∶ 768𝑘 + 64]
        // k for MLKEM512 is 2
        sk_bytes[768 * 2..(768 * 2) + 32].fill(1);

        // now try loading it
        match MLKEM512PrivateKey::from_bytes(&sk_bytes) {
            Ok(_) => panic!("Expected error loading private key with invalid H(ek)"),
            Err(KeyDecodingError(
                "Corrupted private key: computed hash of ek != h_ek stored in private key",
            )) => { /* good */ }
            _ => panic!("Unexpected error loading private key with invalid H(ek)"),
        }

        // check that pk and sk give the same pk_hash
        assert_eq!(pk.compute_hash(), expected_h_ek);
        assert_eq!(sk.pk_hash(), &expected_h_ek);

        /* and with Expanded Keys */
        let pk_expanded = MLKEM512PublicKeyExpanded::from(&pk);
        assert_eq!(pk_expanded.compute_hash(), expected_h_ek);

        let sk_expanded = MLKEM512PrivateKeyExpanded::from(&sk);
        assert_eq!(sk_expanded.pk_hash(), &expected_h_ek);
    }

    #[test]
    fn encode_decode() {
        let seed = KeyMaterial512::from_bytes_as_type(
            &hex::decode(
                "000102030405060708090a0b0c0d0e0f
                101112131415161718191a1b1c1d1e1f
                202122232425262728292a2b2c2d2e2f
                303132333435363738393a3b3c3d3e3f",
            )
            .unwrap(),
            KeyType::Seed,
        )
        .unwrap();

        let (pk1, sk1) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
        let pk1_bytes = pk1.encode();
        let sk1_bytes = sk1.encode();

        let (pk2, sk2) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
        let pk2_bytes = pk2.encode();
        assert_eq!(pk2_bytes.len(), MLKEM512_PK_LEN);
        assert_eq!(pk1_bytes, pk2_bytes);

        let sk2_bytes = sk2.encode();
        assert_eq!(sk2_bytes.len(), MLKEM512_SK_LEN);
        assert_eq!(sk1_bytes, sk2_bytes);

        /* Expanded Keys */
        let pk_expanded = MLKEM512PublicKeyExpanded::from(&pk1);
        assert_eq!(pk_expanded.encode(), pk1_bytes);

        let mut pk_expanded_bytes = [0u8; MLKEM512_PK_LEN];
        let bytes_written = pk_expanded.encode_out(&mut pk_expanded_bytes);
        assert_eq!(bytes_written, MLKEM512_PK_LEN);

        let sk_expanded = MLKEM512PrivateKeyExpanded::from(&sk1);
        assert_eq!(sk_expanded.encode(), sk1_bytes);

        let mut sk_expanded_bytes = [0u8; MLKEM512_SK_LEN];
        let bytes_written = sk_expanded.encode_out(&mut sk_expanded_bytes);
        assert_eq!(bytes_written, MLKEM512_SK_LEN);
    }

    #[test]
    fn seed() {
        let seed = KeyMaterial512::from_bytes_as_type(
            &hex::decode(
                "000102030405060708090a0b0c0d0e0f
                101112131415161718191a1b1c1d1e1f
                202122232425262728292a2b2c2d2e2f
                303132333435363738393a3b3c3d3e3f",
            )
            .unwrap(),
            KeyType::Seed,
        )
        .unwrap();

        let (_pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();

        assert!(sk.seed().is_some());
        assert_eq!(sk.seed().as_ref().unwrap(), &seed);

        // When you pop the seed out, its SecurityStrength will match the ML-KEM parameter set
        let (_pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
        assert_eq!(sk.seed().unwrap().security_strength(), SecurityStrength::_128bit);

        let (_pk, sk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
        assert_eq!(sk.seed().unwrap().security_strength(), SecurityStrength::_192bit);

        let (_pk, sk) = MLKEM1024PrivateKey::from_seed(&seed).unwrap();
        assert_eq!(sk.seed().unwrap().security_strength(), SecurityStrength::_256bit);
        // now load a key from bytes so that it doesn't have a seed
        let (_pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
        let sk_bytes = sk.encode();
        let sk_no_seed = MLKEM512PrivateKey::from_bytes(&sk_bytes).unwrap();
        assert!(sk_no_seed.seed().is_none());

        /* Expanded key */
        let (_pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
        let sk_expanded = MLKEM512PrivateKeyExpanded::from(&sk);
        match sk_expanded.seed() {
            Some(s) => assert_eq!(s, seed),
            None => panic!("Expected expanded key to have seed"),
        }

        // now try an expanded key that doesn't have a seed
        let sk_expanded_no_seed = MLKEM512PrivateKeyExpanded::from(&sk_no_seed);
        assert!(sk_expanded_no_seed.seed().is_none());
    }

    #[test]
    fn invalid_key_load() {
        // FIPS 203 says:
        //      " Indeed, some 12-bit segments could
        //        correspond to an integer greater than 𝑞 − 1 = 3328 but less than 4096."
        // Test these conditions in both private key s_hat and public key t_hat

        match MLKEM512PrivateKey::from_bytes(&[255u8; MLKEM512_SK_LEN]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        };

        match MLKEM512PublicKey::from_bytes(&[255u8; MLKEM512_PK_LEN]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Expected malformed key to be rejected"),
        };
    }

    /// FIPS 203 Section 7.3 (ByteDecode12 is not one-to-one above q - 1): a decapsulation key whose
    /// first 12-bit coefficient is q must be refused by the coefficient check itself. An all-0xFF
    /// key is caught earlier by the H(ek) mismatch, so this is the case that reaches the check.
    #[test]
    fn private_key_coefficient_equal_to_q_is_refused() {
        let (_pk, sk) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let mut bytes = sk.encode();
        // ByteEncode12 is little-endian: coefficient 0 is byte 0 and the low nibble of byte 1.
        let coeff: u16 = 3329;
        bytes[0] = (coeff & 0xFF) as u8;
        bytes[1] = (bytes[1] & 0xF0) | ((coeff >> 8) as u8);
        match MLKEM512PrivateKey::from_bytes(&bytes) {
            Err(KeyDecodingError(_)) => { /* good */ }
            other => panic!("expected a DecodingError, got {other:?}"),
        }
        // and q - 1 is in range
        let coeff: u16 = 3328;
        bytes[0] = (coeff & 0xFF) as u8;
        bytes[1] = (bytes[1] & 0xF0) | ((coeff >> 8) as u8);
        MLKEM512PrivateKey::from_bytes(&bytes).unwrap();
    }

    #[test]
    fn test_eq() {
        // MLKEM512

        let (pk, sk) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

        // basic equality checks
        assert_eq!(pk, pk);
        assert_eq!(pk, pk.clone());
        assert_eq!(pk, MLKEM512PublicKey::from_bytes(&pk.encode()).unwrap());

        assert_eq!(sk, sk);
        assert_eq!(sk, sk.clone());
        assert_eq!(sk, MLKEM512PrivateKey::from_bytes(&sk.encode()).unwrap());

        // inequality checks
        let mut bytes = pk.encode();
        // The flipped octet is the last one, which is in rho for a public key and in z for a
        // private key: any value there decodes. A flip inside the 12-bit coefficients can push one
        // to q or above, which decoding rightly refuses; with a random key that failed now and then.
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(pk, MLKEM512PublicKey::from_bytes(&bytes).unwrap());

        let mut bytes = sk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(sk, MLKEM512PrivateKey::from_bytes(&bytes).unwrap());

        // MLKEM768

        let (pk, sk) = MLKEM768PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

        // basic equality checks
        assert_eq!(pk, pk);
        assert_eq!(pk, pk.clone());
        assert_eq!(pk, MLKEM768PublicKey::from_bytes(&pk.encode()).unwrap());

        assert_eq!(sk, sk);
        assert_eq!(sk, sk.clone());
        assert_eq!(sk, MLKEM768PrivateKey::from_bytes(&sk.encode()).unwrap());

        // inequality checks
        let mut bytes = pk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(pk, MLKEM768PublicKey::from_bytes(&bytes).unwrap());

        let mut bytes = sk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(sk, MLKEM768PrivateKey::from_bytes(&bytes).unwrap());

        // MLKEM1024

        let (pk, sk) = MLKEM1024PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

        // basic equality checks
        assert_eq!(pk, pk);
        assert_eq!(pk, pk.clone());
        assert_eq!(pk, MLKEM1024PublicKey::from_bytes(&pk.encode()).unwrap());

        assert_eq!(sk, sk);
        assert_eq!(sk, sk.clone());
        assert_eq!(sk, MLKEM1024PrivateKey::from_bytes(&sk.encode()).unwrap());

        // inequality checks
        let mut bytes = pk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(pk, MLKEM1024PublicKey::from_bytes(&bytes).unwrap());

        let mut bytes = sk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(sk, MLKEM1024PrivateKey::from_bytes(&bytes).unwrap());

        /* Expanded keys */

        let (pk, sk) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let pk_expanded = MLKEM512PublicKeyExpanded::from_bytes(&pk.encode()).unwrap();
        let sk_expanded = MLKEM512PrivateKeyExpanded::from_bytes(&sk.encode()).unwrap();

        // basic equality checks
        assert_eq!(pk_expanded, pk_expanded);
        assert_eq!(pk_expanded, pk_expanded.clone());
        assert_eq!(pk_expanded, MLKEM512PublicKeyExpanded::from_bytes(&pk.encode()).unwrap());
        assert_eq!(pk_expanded.encode(), pk.encode());

        assert_eq!(sk_expanded, sk_expanded);
        assert_eq!(sk_expanded, sk_expanded.clone());
        assert_eq!(sk_expanded, MLKEM512PrivateKeyExpanded::from_bytes(&sk.encode()).unwrap());
        assert_eq!(sk_expanded.encode(), sk.encode());

        // inequality checks
        let mut bytes = pk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(pk_expanded, MLKEM512PublicKeyExpanded::from_bytes(&bytes).unwrap());

        let mut bytes = sk.encode();
        *bytes.last_mut().unwrap() ^= 0x01;
        assert_ne!(sk_expanded, MLKEM512PrivateKeyExpanded::from_bytes(&bytes).unwrap());
    }

    /// Tests that no private data is displayed
    #[test]
    fn test_display() {
        let (pk512, sk512) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let (pk768, sk768) = MLKEM768PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let (pk1024, sk1024) = MLKEM1024PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

        /*** MLDSAPublicKey ***/
        // fmt

        let pk_str = format!("{}", pk512);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-512, pub_key_hash:"));

        let pk_str = format!("{}", pk768);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-768, pub_key_hash:"));

        let pk_str = format!("{}", pk1024);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-1024, pub_key_hash:"));

        // debug
        let pk_str = format!("{:?}", pk512);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-512, pub_key_hash:"));

        let pk_str = format!("{:?}", pk768);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-768, pub_key_hash:"));

        let pk_str = format!("{:?}", pk1024);
        assert!(pk_str.contains("MLKEMPublicKey { alg: ML-KEM-1024, pub_key_hash:"));

        /*** MLDSAPrivateKey ***/
        // fmt
        let sk_str = format!("{}", sk512);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-512>("));

        let sk_str = format!("{}", sk768);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-768>("));

        let sk_str = format!("{}", sk1024);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-1024>("));

        // debug
        let sk_str = format!("{:?}", sk512);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-512>("), "{sk_str}");

        let sk_str = format!("{:?}", sk768);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-768>("), "{sk_str}");

        let sk_str = format!("{:?}", sk1024);
        assert!(sk_str.starts_with("MLKEMPrivateKey<ML-KEM-1024>("), "{sk_str}");
    }

    /// Tests that no private data is displayed
    #[test]
    fn test_display_expanded_key() {
        use bouncycastle_pqc::mlkem::{MLKEM512PrivateKeyExpanded, MLKEM512PublicKeyExpanded};
        use bouncycastle_pqc::mlkem::{MLKEM768PrivateKeyExpanded, MLKEM768PublicKeyExpanded};
        use bouncycastle_pqc::mlkem::{MLKEM1024PrivateKeyExpanded, MLKEM1024PublicKeyExpanded};

        let (pk512, sk512) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let pk512 = MLKEM512PublicKeyExpanded::from(&pk512);
        let sk512 = MLKEM512PrivateKeyExpanded::from(&sk512);

        let (pk768, sk768) = MLKEM768PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let pk768 = MLKEM768PublicKeyExpanded::from(&pk768);
        let sk768 = MLKEM768PrivateKeyExpanded::from(&sk768);

        let (pk1024, sk1024) = MLKEM1024PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let pk1024 = MLKEM1024PublicKeyExpanded::from(&pk1024);
        let sk1024 = MLKEM1024PrivateKeyExpanded::from(&sk1024);

        /*** MLDSAPublicKey ***/
        // fmt

        let pk_str = format!("{}", pk512);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-512, pub_key_hash:"));

        let pk_str = format!("{}", pk768);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-768, pub_key_hash:"));

        let pk_str = format!("{}", pk1024);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-1024, pub_key_hash:"));

        // debug
        let pk_str = format!("{:?}", pk512);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-512, pub_key_hash:"));

        let pk_str = format!("{:?}", pk768);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-768, pub_key_hash:"));

        let pk_str = format!("{:?}", pk1024);
        assert!(pk_str.contains("MLKEMPublicKeyExpanded { alg: ML-KEM-1024, pub_key_hash:"));

        /*** MLDSAPrivateKey ***/
        // fmt
        let sk_str = format!("{}", sk512);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-512>("));

        let sk_str = format!("{}", sk768);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-768>("));

        let sk_str = format!("{}", sk1024);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-1024>("));

        // debug
        let sk_str = format!("{:?}", sk512);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-512>("), "{sk_str}");

        let sk_str = format!("{:?}", sk768);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-768>("), "{sk_str}");

        let sk_str = format!("{:?}", sk1024);
        assert!(sk_str.starts_with("MLKEMPrivateKeyExpanded<ML-KEM-1024>("), "{sk_str}");
    }
}
