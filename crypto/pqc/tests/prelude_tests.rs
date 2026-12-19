//! `bouncycastle_pqc::prelude` alone brings the methods of the calls below into scope: ML-KEM and ML-DSA,
//! in both forms, FrodoKEM and SLH-DSA are called below with no other trait imported.

use bouncycastle_pqc::frodokem::eFrodoKEM976SHAKEPrivateKey;
use bouncycastle_pqc::frodokem_lowmemory::eFrodoKEM976SHAKESeedPrivateKey;
use bouncycastle_pqc::mldsa::MLDSA65;
use bouncycastle_pqc::mldsa_lowmemory::MLDSA65 as MLDSA65LowMemory;
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
use bouncycastle_pqc::prelude::*;
use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128f;
use bouncycastle_rng::HashDRBG_SHA512;

#[test]
fn mlkem() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    assert!(*sk.pk().unwrap() == pk);

    let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
    assert_eq!(sk.decaps(&ct, ()).unwrap(), ss);

    let (ct, ss) = pk.create_encapsulator(()).unwrap().encaps(&mut rng).unwrap();
    assert_eq!(sk.create_decapsulator(()).unwrap().decaps(&ct).unwrap(), ss);
}

#[test]
fn mlkem_lowmemory() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = MLKEM768SeedPrivateKey::generate(&mut rng).unwrap();
    let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
    assert_eq!(sk.decaps(&ct, ()).unwrap(), ss);
}

#[test]
fn mldsa() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = MLDSA65::keygen(&mut rng).unwrap();
    assert!(sk.derive_pk() == pk);

    let sig = sk.sign(b"message", b"", &mut rng).unwrap();
    pk.verify(b"message", b"", &sig).unwrap();

    let mut signer = sk.create_signer(b"", &mut rng).unwrap();
    signer.do_update(b"message");
    let streamed = signer.do_final().unwrap();
    let mut verifier = pk.create_verifier(b"").unwrap();
    verifier.do_update(b"message");
    verifier.do_verify_final(&streamed).unwrap();

    let mu = pk.compute_mu(b"message", b"").unwrap();
    let sig = sk.sign_mu(&mu, &mut rng).unwrap();
    pk.verify(b"message", b"", &sig).unwrap();
}

#[test]
fn mldsa_lowmemory() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = MLDSA65LowMemory::keygen(&mut rng).unwrap();
    let sig = sk.sign(b"message", b"", &mut rng).unwrap();
    pk.verify(b"message", b"", &sig).unwrap();
}

#[test]
fn frodokem() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = eFrodoKEM976SHAKEPrivateKey::generate(&mut rng).unwrap();
    assert!(*sk.pk().unwrap() == pk);

    let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
    assert_eq!(sk.decaps(&ct, ()).unwrap(), ss);

    let (ct, ss) = pk.create_encapsulator(()).unwrap().encaps(&mut rng).unwrap();
    assert_eq!(sk.create_decapsulator(()).unwrap().decaps(&ct).unwrap(), ss);
}

#[test]
fn frodokem_lowmemory() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = eFrodoKEM976SHAKESeedPrivateKey::generate(&mut rng).unwrap();
    assert!(sk.pk().unwrap() == pk);
    let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
    assert_eq!(sk.decaps(&ct, ()).unwrap(), ss);
}

#[test]
fn slhdsa() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = SLHDSA_SHA2_128f::keygen(&mut rng).unwrap();
    assert!(sk.pub_key().unwrap() == pk);

    let sig = sk.sign(b"message", b"", &mut rng).unwrap();
    pk.verify(b"message", b"", &sig).unwrap();
    assert_eq!(
        sk.sign_deterministic(b"message", b"").unwrap(),
        sk.sign_deterministic(b"message", b"").unwrap()
    );

    let hash_sk = sk.as_prehash::<bouncycastle_digest::sha2::SHA256>();
    let mut signer = hash_sk.create_signer(b"", &mut rng).unwrap();
    signer.do_update(b"message");
    let streamed = signer.do_final().unwrap();
    let mut verifier =
        pk.as_prehash::<bouncycastle_digest::sha2::SHA256>().create_verifier(b"").unwrap();
    verifier.do_update(b"message");
    verifier.do_verify_final(&streamed).unwrap();
}
