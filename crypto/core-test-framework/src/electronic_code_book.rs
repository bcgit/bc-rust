//! Shared conformance tests for [`ElectronicCodeBook`] implementors.

use crate::DUMMY_SEED;
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::ElectronicCodeBook;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;

/// Instance of the test framework.
pub struct TestFrameworkElectronicCodeBook {
    // Put any config options here
}

impl Default for TestFrameworkElectronicCodeBook {
    fn default() -> Self {
        Self::new()
    }
}

impl TestFrameworkElectronicCodeBook {
    /// The suite with its default settings.
    pub fn new() -> Self {
        Self {}
    }

    /// Exercises the trait contract for one implementor.
    ///
    /// Checks, in order:
    /// * `decrypt_block` inverts `encrypt_block` on every block of [`DUMMY_SEED`];
    /// * the permutation actually permutes (a block is not left unchanged);
    /// * distinct inputs give distinct outputs, i.e. it is injective on the blocks tested;
    /// * `encrypt_2blocks` agrees with two `encrypt_block` calls **including their order**, and
    ///   likewise for `decrypt_2blocks` -- this is what pins each implementor's pair methods to
    ///   single-block semantics, and it is the reason the pair methods are worth having in the trait at all;
    /// * the pair methods round-trip each other;
    /// * `encrypt_4blocks` / `decrypt_4blocks` likewise agree with four single-block calls in
    ///   order, and round-trip each other, and so do `encrypt_8blocks` / `decrypt_8blocks` with
    ///   eight and `encrypt_16blocks` / `decrypt_16blocks` with sixteen;
    /// * a key of the wrong [`KeyType`] is rejected;
    /// * the security-strength policy matches [`Algorithm::MAX_SECURITY_STRENGTH`].
    ///
    /// [`Algorithm::MAX_SECURITY_STRENGTH`]: bouncycastle_core::traits::Algorithm::MAX_SECURITY_STRENGTH
    pub fn test<
        const KEY_LEN: usize,
        const BLOCK_LEN: usize,
        P: ElectronicCodeBook<KEY_LEN, BLOCK_LEN>,
    >(
        &self,
    ) {
        let key = KeyMaterial::<KEY_LEN>::from_bytes_as_type(
            &DUMMY_SEED[..KEY_LEN],
            KeyType::SymmetricCipherKey,
        )
        .unwrap();
        let perm = P::new(&key).unwrap();

        let blocks = DUMMY_SEED.as_chunks::<BLOCK_LEN>().0;

        // encrypt / decrypt are inverses, and the permutation is not the identity.
        for block in blocks.iter() {
            let mut buf = *block;
            perm.encrypt_block(&mut buf);
            assert_ne!(&buf, block, "encrypt_block must not be the identity");
            perm.decrypt_block(&mut buf);
            assert_eq!(&buf, block, "decrypt_block must invert encrypt_block");

            // ...and the other way round, since a mode may call either direction first.
            let mut buf = *block;
            perm.decrypt_block(&mut buf);
            assert_ne!(&buf, block, "decrypt_block must not be the identity");
            perm.encrypt_block(&mut buf);
            assert_eq!(&buf, block, "encrypt_block must invert decrypt_block");
        }

        // Distinct inputs must give distinct outputs. A permutation is injective, so this catches
        // an implementation that collapses inputs (e.g. one that masks part of the block away).
        for pair in blocks.as_chunks::<2>().0.iter() {
            let [a, b] = pair;
            assert_ne!(a, b, "DUMMY_SEED blocks should differ; test setup problem");
            let mut ea = *a;
            let mut eb = *b;
            perm.encrypt_block(&mut ea);
            perm.encrypt_block(&mut eb);
            assert_ne!(ea, eb, "distinct blocks must encrypt to distinct blocks");
        }

        // The pair methods must be indistinguishable from the single-block ones, in both slots.
        // An implementation that swapped the two results, or processed only one of them, fails here.
        for pair in blocks.as_chunks::<2>().0.iter() {
            let [a, b] = pair;

            let mut singly = [*a, *b];
            perm.encrypt_block(&mut singly[0]);
            perm.encrypt_block(&mut singly[1]);
            let mut paired = [*a, *b];
            perm.encrypt_2blocks(&mut paired);
            assert_eq!(paired, singly, "encrypt_2blocks must match two encrypt_block calls");

            let mut singly = [*a, *b];
            perm.decrypt_block(&mut singly[0]);
            perm.decrypt_block(&mut singly[1]);
            let mut paired = [*a, *b];
            perm.decrypt_2blocks(&mut paired);
            assert_eq!(paired, singly, "decrypt_2blocks must match two decrypt_block calls");

            // Round-trip through the pair methods alone.
            let mut buf = [*a, *b];
            perm.encrypt_2blocks(&mut buf);
            perm.decrypt_2blocks(&mut buf);
            assert_eq!(buf, [*a, *b], "decrypt_2blocks must invert encrypt_2blocks");
        }

        // The four-block methods must be indistinguishable from four single-block calls, in every
        // slot, however the implementor builds them (two pair calls, one four-lane pass, or singly).
        let fours = blocks.as_chunks::<4>().0;
        assert!(
            !fours.is_empty(),
            "DUMMY_SEED should hold at least four blocks; test setup problem"
        );
        for four in fours.iter() {
            let mut singly = *four;
            for block in singly.iter_mut() {
                perm.encrypt_block(block);
            }
            let mut batched = *four;
            perm.encrypt_4blocks(&mut batched);
            assert_eq!(batched, singly, "encrypt_4blocks must match four encrypt_block calls");

            let mut singly = *four;
            for block in singly.iter_mut() {
                perm.decrypt_block(block);
            }
            let mut batched = *four;
            perm.decrypt_4blocks(&mut batched);
            assert_eq!(batched, singly, "decrypt_4blocks must match four decrypt_block calls");

            let mut buf = *four;
            perm.encrypt_4blocks(&mut buf);
            perm.decrypt_4blocks(&mut buf);
            assert_eq!(buf, *four, "decrypt_4blocks must invert encrypt_4blocks");
        }

        // The eight-block methods likewise, whether provided (two four-block calls) or
        // overridden by an engine that runs eight at once.
        let eights = blocks.as_chunks::<8>().0;
        assert!(
            !eights.is_empty(),
            "DUMMY_SEED should hold at least eight blocks; test setup problem"
        );
        for eight in eights.iter() {
            let mut singly = *eight;
            for block in singly.iter_mut() {
                perm.encrypt_block(block);
            }
            let mut batched = *eight;
            perm.encrypt_8blocks(&mut batched);
            assert_eq!(batched, singly, "encrypt_8blocks must match eight encrypt_block calls");

            let mut singly = *eight;
            for block in singly.iter_mut() {
                perm.decrypt_block(block);
            }
            let mut batched = *eight;
            perm.decrypt_8blocks(&mut batched);
            assert_eq!(batched, singly, "decrypt_8blocks must match eight decrypt_block calls");

            let mut buf = *eight;
            perm.encrypt_8blocks(&mut buf);
            perm.decrypt_8blocks(&mut buf);
            assert_eq!(buf, *eight, "decrypt_8blocks must invert encrypt_8blocks");
        }

        // And the sixteen-block methods.
        let sixteens = blocks.as_chunks::<16>().0;
        assert!(
            !sixteens.is_empty(),
            "DUMMY_SEED should hold at least sixteen blocks; test setup problem"
        );
        for sixteen in sixteens.iter() {
            let mut singly = *sixteen;
            for block in singly.iter_mut() {
                perm.encrypt_block(block);
            }
            let mut batched = *sixteen;
            perm.encrypt_16blocks(&mut batched);
            assert_eq!(batched, singly, "encrypt_16blocks must match sixteen encrypt_block calls");

            let mut singly = *sixteen;
            for block in singly.iter_mut() {
                perm.decrypt_block(block);
            }
            let mut batched = *sixteen;
            perm.decrypt_16blocks(&mut batched);
            assert_eq!(batched, singly, "decrypt_16blocks must match sixteen decrypt_block calls");

            let mut buf = *sixteen;
            perm.encrypt_16blocks(&mut buf);
            perm.decrypt_16blocks(&mut buf);
            assert_eq!(buf, *sixteen, "decrypt_16blocks must invert encrypt_16blocks");
        }

        // A pair of *identical* blocks must give a pair of identical outputs. This catches an
        // implementation whose two lanes are not actually independent.
        let block = blocks[0];
        let mut buf = [block, block];
        perm.encrypt_2blocks(&mut buf);
        assert_eq!(buf[0], buf[1], "identical inputs must give identical outputs");
        let mut single = block;
        perm.encrypt_block(&mut single);
        assert_eq!(buf[0], single);

        // error case: KeyMaterial of the wrong type
        let mac_key =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN], KeyType::MACKey)
                .unwrap();
        match P::new(&mac_key) {
            Err(SymmetricCipherError::KeyMaterialError(_)) => { /* good */ }
            _ => panic!("A key that is not a SymmetricCipherKey should have been rejected"),
        };

        // error case: security strengths too weak, and strong enough
        let mut key = KeyMaterial::<KEY_LEN>::from_bytes_as_type(
            &DUMMY_SEED[..KEY_LEN],
            KeyType::SymmetricCipherKey,
        )
        .unwrap();
        let security_strengths = [
            SecurityStrength::None,
            SecurityStrength::_112bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_256bit,
        ];
        for ss in security_strengths.iter() {
            // `set_security_strength` enforces its key-length guard even inside a
            // do_hazardous_operations() closure, so skip the strengths a KEY_LEN-byte key cannot
            // carry. Do NOT relax that guard in `KeyMaterial`: core's
            // `test_hazardous_ops_error_handling` requires it to stay enforced.
            if ss > &SecurityStrength::from_bytes(KEY_LEN) {
                continue;
            }

            // Tag the key at an arbitrary strength for the purpose of this test.
            do_hazardous_operations(&mut key, |key| key.set_security_strength(*ss)).unwrap();

            match P::new(&key) {
                Ok(_) => assert!(
                    ss >= &P::MAX_SECURITY_STRENGTH,
                    "should have required a key at least as strong as the algorithm"
                ),
                Err(SymmetricCipherError::KeyMaterialError(_)) => assert!(
                    ss < &P::MAX_SECURITY_STRENGTH,
                    "should not have rejected a key strong enough for the algorithm"
                ),
                _ => panic!("Unexpected error"),
            };
            // The weak-key form waives the strength, and only that.
            assert!(P::new_allow_weak(&key).is_ok(), "the weak form refused strength {ss:?}");
        }

        // What the weak-key form still refuses: a key of another type, of no type, and a
        // short one.
        let refused = |key: &KeyMaterial<KEY_LEN>, what: &str| match P::new_allow_weak(key) {
            Err(SymmetricCipherError::KeyMaterialError(_)) => {}
            _ => panic!("the weak form took {what}"),
        };
        refused(&mac_key, "a MACKey");
        let unknown =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN], KeyType::Unknown)
                .unwrap();
        refused(&unknown, "an Unknown key");
        refused(&KeyMaterial::<KEY_LEN>::new(), "a Zeroized key");
        let short = KeyMaterial::<KEY_LEN>::from_bytes_as_type(
            &DUMMY_SEED[..KEY_LEN - 1],
            KeyType::SymmetricCipherKey,
        )
        .unwrap();
        refused(&short, "a short key");
    }
}
