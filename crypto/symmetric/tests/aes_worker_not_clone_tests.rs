//! No worker of `bouncycastle_symmetric::modes` is `Clone` (issue #173): two copies of an encryptor would go on
//! from one nonce, counter or keystream position and encrypt two messages under the same
//! keystream. A second worker is made from the key instead. Workers that live in their own modules
//! (Ascon, ChaCha20, Poly1305) are asserted there.
//!
//! The check is at compile time. `NotClone<A>` has one impl for every type and a second for
//! every `Clone` type, so `<T as NotClone<_>>` can be inferred only for a `T` that is not
//! `Clone`; for one that is, this file does not compile. The last test shows the same line
//! compiling for a key, which is `Clone`, once the impl is named.
//!
//! The padded workers and `StreamCipher` wrap another worker, so a derived `Clone` on them would
//! be conditional on it. They are therefore also named over `CloneInner`, an inner worker that is
//! `Clone`: over a real one, which is not, the line would pass whatever the wrapper derived.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::KeyStream;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{AlgorithmInfo, BlockCipherDecryptor, BlockCipherEncryptor};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::modes::hazmat::ecb::ECBWorker;
use bouncycastle_symmetric::modes::{
    CBC, CBCCSWorker, CBCWorker, CCMDecryptor, CCMEncryptor, CCMPacketDecryptor,
    CCMPacketEncryptor, CFB8Worker, CFBWorker, CMACWorker, CS1, CS2, CS3, CTRWorker, GCMWorker,
    GMACWorker, KWPWorker, KWWorker, OFBWorker, TKWWorker,
};
use bouncycastle_symmetric::padding::{
    PKCS7, PaddedBlockCipherDecryptor, PaddedBlockCipherEncryptor,
};
use bouncycastle_symmetric::stream::StreamCipher;
use bouncycastle_symmetric::tdes::hazmat::TDESInternal;
use bouncycastle_symmetric::{Decrypting, Encrypting};

trait NotClone<A> {
    fn witness() {}
}
impl<T: ?Sized> NotClone<()> for T {}
impl<T: ?Sized + Clone> NotClone<u8> for T {}

type P = AES128Internal;

/// An inner worker that is `Clone`, for the wrappers. Never run.
#[derive(Clone)]
struct CloneInner;

impl AlgorithmInfo for CloneInner {
    fn alg_name(&self) -> &'static str {
        "CloneInner"
    }
    fn max_security_strength(&self) -> SecurityStrength {
        SecurityStrength::None
    }
}
impl BlockCipherEncryptor<16, 16> for CloneInner {
    fn do_encrypt_blocks_inplace(
        &mut self,
        blocks: &mut [[u8; 16]],
    ) -> Result<usize, SymmetricCipherError> {
        Ok(blocks.len() * 16)
    }
}
impl BlockCipherDecryptor<16, 16> for CloneInner {
    fn do_decrypt_blocks_inplace(
        &mut self,
        blocks: &mut [[u8; 16]],
    ) -> Result<usize, SymmetricCipherError> {
        Ok(blocks.len() * 16)
    }
}
impl KeyStream<12, 16> for CloneInner {
    fn remaining_blocks(&self) -> u64 {
        0
    }
    fn apply_blocks(&mut self, _blocks: &mut [[u8; 16]]) {}
}

macro_rules! not_clone {
    ($($t:ty),+ $(,)?) => {
        $( <$t as NotClone<_>>::witness(); )+
    };
}

#[test]
fn cipher_workers_are_not_clone() {
    not_clone!(
        CBCWorker<'static, P, Encrypting, 16>,
        CBCWorker<'static, P, Decrypting, 16>,
        PaddedBlockCipherEncryptor<CBCWorker<'static, P, Encrypting, 16>, PKCS7, 16, 16>,
        PaddedBlockCipherDecryptor<CBCWorker<'static, P, Decrypting, 16>, PKCS7, 16, 16>,
        CBCCSWorker<'static, P, Encrypting, CS1>,
        CBCCSWorker<'static, P, Decrypting, CS1>,
        CBCCSWorker<'static, P, Encrypting, CS2>,
        CBCCSWorker<'static, P, Decrypting, CS2>,
        CBCCSWorker<'static, P, Encrypting, CS3>,
        CBCCSWorker<'static, P, Decrypting, CS3>,
        CFBWorker<'static, P, Encrypting, 16>,
        CFBWorker<'static, P, Decrypting, 16>,
        CFB8Worker<'static, P, Encrypting, 16>,
        CFB8Worker<'static, P, Decrypting, 16>,
        CTRWorker<'static, P, Encrypting, 16, 12>,
        CTRWorker<'static, P, Decrypting, 16, 12>,
        OFBWorker<'static, P, Encrypting, 16>,
        OFBWorker<'static, P, Decrypting, 16>,
        ECBWorker<'static, P, Encrypting, 16>,
        ECBWorker<'static, P, Decrypting, 16>,
        GCMWorker<'static, P, Encrypting, 16>,
        GCMWorker<'static, P, Decrypting, 16>,
        CCMEncryptor<'static, P, 12, 16>,
        CCMDecryptor<'static, P, 12, 16>,
        CCMPacketEncryptor<'static, P, 16, 12, 16, 64, 1024>,
        CCMPacketDecryptor<'static, P, 16, 12, 16, 64, 1024>,
    );
}

#[test]
fn wrappers_are_not_clone_over_a_clone_inner_worker() {
    not_clone!(
        PaddedBlockCipherEncryptor<CloneInner, PKCS7, 16, 16>,
        PaddedBlockCipherDecryptor<CloneInner, PKCS7, 16, 16>,
        StreamCipher<CloneInner, Encrypting, 12, 16>,
        StreamCipher<CloneInner, Decrypting, 12, 16>,
    );
}

#[test]
fn mac_and_key_wrap_workers_are_not_clone() {
    not_clone!(
        CMACWorker<'static, P, Encrypting, 16>,
        CMACWorker<'static, P, Decrypting, 16>,
        GMACWorker<'static, P, Encrypting, 16>,
        GMACWorker<'static, P, Decrypting, 16>,
        KWWorker<'static, P, Encrypting>,
        KWWorker<'static, P, Decrypting>,
        KWPWorker<'static, P, Encrypting>,
        KWPWorker<'static, P, Decrypting>,
        // TKW is over a 64-bit block, so over TDEA.
        TKWWorker<'static, TDESInternal, Encrypting>,
        TKWWorker<'static, TDESInternal, Decrypting>,
    );
}

/// The control: a key is `Clone`, so both impls apply to it and the impl has to be named.
#[test]
fn a_key_is_clone() {
    <AES128Key<CBC<PKCS7>> as NotClone<u8>>::witness();
    <AES128Key<CBC<PKCS7>> as NotClone<()>>::witness();
}
