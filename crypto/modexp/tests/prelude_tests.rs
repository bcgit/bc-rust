//! `bouncycastle_modexp::prelude` alone brings the methods of the calls below into scope: RSA key
//! generation, signatures and RSASVE are called below with no other trait imported.

use bouncycastle_modexp::rsa::RSAKEMPrivateKey;

use bouncycastle_modexp::rsa::RSAPrivateKey;

use bouncycastle_modexp::rsa::RSASSA_PSS;

use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::prelude::*;
use bouncycastle_modexp::rsa::RSA2048;
use bouncycastle_rng::HashDRBG_SHA512;

#[test]
fn signature() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::generate(&mut rng).unwrap();

    let sig = sk.sign(b"message", (), &mut rng).unwrap();
    assert_eq!(sig.len(), 256);
    pk.verify(b"message", (), &sig).unwrap();

    let mut signer = sk.create_signer((), &mut rng).unwrap();
    signer.do_update(b"message");
    let streamed = signer.do_final().unwrap();
    let mut verifier = pk.create_verifier(()).unwrap();
    verifier.do_update(b"message");
    verifier.do_verify_final(&streamed).unwrap();
}

#[test]
fn kem() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let (ct, ss) = pk.encaps(&mut rng, RawSharedSecret).unwrap();
    assert!(sk.decaps(&ct, RawSharedSecret).unwrap().equals(&ss));
}
