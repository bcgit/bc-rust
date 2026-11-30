//! HPKE's allocating forms: `seal` / `open` on a context and on the keys, and `auth_seal` /
//! `auth_open`. Each is its `_out` form into a buffer of the length that form needs, so the two
//! interleave on one context. The scheme's own tests are in `hpke_tests.rs`.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};
use bouncycastle_hybrid::hpke::{
    HPKEAuthRecipient, HPKEAuthSender, HPKEContext, HPKEError, HPKEParams, HPKERecipient,
    HPKESender, NT, Recipient, Sender,
};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;

type Aes128Gcm = AES128Key<GCM>;
type Params<'a> = HPKEParams<'a, SHA256, Aes128Gcm>;

const TAG_FAILED: HPKEError = HPKEError::AEADError(SymmetricCipherError::AEADTagCheckFailed);

// RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base mode.
const A_1_1_SK_RM: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";
const A_1_1_ENC: &str = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431";
const A_1_1_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const A_1_1_AAD_0: &str = "436f756e742d30";
const A_1_1_PT_0: &str = "4265617574792069732074727574682c20747275746820626561757479";
const A_1_1_CT_0: &str =
    "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a";
const A_1_1_AAD_1: &str = "436f756e742d31";
const A_1_1_CT_1: &str =
    "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84";

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn keys() -> (X25519PublicKey, X25519PrivateKey) {
    X25519PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap()
}

fn contexts() -> (HPKEContext<Sender, SHA256, Aes128Gcm>, HPKEContext<Recipient, SHA256, Aes128Gcm>)
{
    let (pk, sk) = keys();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (enc, sender) = pk.setup_sender(&mut rng, Params::new(b"info")).unwrap();
    (sender, sk.setup_recipient(&enc, Params::new(b"info")).unwrap())
}

#[test]
fn rfc_9180_appendix_a_1_1_opens() {
    let sk = X25519PrivateKey::from_bytes(&h(A_1_1_SK_RM)).unwrap();
    let enc: [u8; 32] = h(A_1_1_ENC).try_into().unwrap();
    let info = h(A_1_1_INFO);
    let params = Params::new(&info);

    let mut context = sk.setup_recipient(&enc, params).unwrap();
    assert_eq!(context.open(&h(A_1_1_AAD_0), &h(A_1_1_CT_0)).unwrap(), h(A_1_1_PT_0));
    // The second message is the second position: `open` advanced the sequence.
    assert_eq!(context.open(&h(A_1_1_AAD_1), &h(A_1_1_CT_1)).unwrap(), h(A_1_1_PT_0));

    // The single-shot Open is a setup and the first message.
    assert_eq!(sk.open(&enc, params, &h(A_1_1_AAD_0), &h(A_1_1_CT_0)).unwrap(), h(A_1_1_PT_0));
    assert_eq!(sk.open(&enc, params, &h(A_1_1_AAD_0), &h(A_1_1_CT_1)), Err(TAG_FAILED));
}

#[test]
fn seal_and_open_interleave_with_their_out_forms() {
    let (mut sender, mut recipient) = contexts();

    // `seal`, opened by `open_out`.
    let ct = sender.seal(b"aad", b"first").unwrap();
    assert_eq!(ct.len(), 5 + NT);
    let mut pt = [0xFFu8; 5];
    assert_eq!(recipient.open_out(b"aad", &ct, &mut pt), Ok(5));
    assert_eq!(&pt, b"first");

    // `seal_out`, opened by `open`.
    let mut ct = [0u8; 6 + NT];
    sender.seal_out(b"aad", b"second", &mut ct).unwrap();
    assert_eq!(recipient.open(b"aad", &ct).unwrap(), b"second");

    // An empty message is a tag alone, and opens to nothing.
    let ct = sender.seal(b"aad", b"").unwrap();
    assert_eq!(ct.len(), NT);
    assert_eq!(recipient.open(b"aad", &ct).unwrap(), b"");
}

#[test]
fn a_failed_open_does_not_use_up_a_position() {
    let (mut sender, mut recipient) = contexts();
    let ct = sender.seal(b"aad", b"hello").unwrap();

    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(recipient.open(b"aad", &bad), Err(TAG_FAILED));
    assert_eq!(recipient.open(b"AAD", &ct), Err(TAG_FAILED));
    // Shorter than a tag: the AEAD's refusal, not a panic.
    assert!(matches!(recipient.open(b"aad", &ct[..NT - 1]), Err(HPKEError::AEADError(_))));
    assert!(matches!(recipient.open(b"aad", &[]), Err(HPKEError::AEADError(_))));

    // The message itself still opens as the first, and not as the second.
    assert_eq!(recipient.open(b"aad", &ct).unwrap(), b"hello");
    assert_eq!(recipient.open(b"aad", &ct), Err(TAG_FAILED));
}

#[test]
fn the_single_shot_forms_round_trip() {
    let (pk, sk) = keys();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let params = Params::new(b"single shot");

    let (enc, ct) = pk.seal(&mut rng, params, b"aad", b"shot").unwrap();
    assert_eq!(ct.len(), 4 + NT);
    assert_eq!(sk.open(&enc, params, b"aad", &ct).unwrap(), b"shot");
    // They are the `_out` forms: each opens the other's.
    let mut pt = [0u8; 4];
    assert_eq!(sk.open_out(&enc, params, b"aad", &ct, &mut pt), Ok(4));
    assert_eq!(&pt, b"shot");
    let mut ct = [0u8; 4 + NT];
    let (enc, _) = pk.seal_out(&mut rng, params, b"aad", b"shot", &mut ct).unwrap();
    assert_eq!(sk.open(&enc, params, b"aad", &ct).unwrap(), b"shot");

    // Other parameters, other aad and another key do not open it.
    assert_eq!(sk.open(&enc, Params::new(b"other"), b"aad", &ct), Err(TAG_FAILED));
    assert_eq!(sk.open(&enc, params, b"AAD", &ct), Err(TAG_FAILED));
    let (_, other) = keys();
    assert_eq!(other.open(&enc, params, b"aad", &ct), Err(TAG_FAILED));
}

#[test]
fn the_authenticated_single_shot_forms_round_trip() {
    let (pk_r, sk_r) = keys();
    let (pk_s, sk_s) = keys();
    let (pk_other, _) = keys();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let params = Params::new(b"auth");

    let (enc, ct) = pk_r.auth_seal(&mut rng, &sk_s, params, b"aad", b"shot").unwrap();
    assert_eq!(ct.len(), 4 + NT);
    assert_eq!(sk_r.auth_open(&enc, &pk_s, params, b"aad", &ct).unwrap(), b"shot");
    let mut pt = [0u8; 4];
    assert_eq!(sk_r.auth_open_out(&enc, &pk_s, params, b"aad", &ct, &mut pt), Ok(4));
    assert_eq!(&pt, b"shot");

    // The sender's key is bound in: another sender's public key, or the unauthenticated mode,
    // does not open it.
    assert_eq!(sk_r.auth_open(&enc, &pk_other, params, b"aad", &ct), Err(TAG_FAILED));
    assert_eq!(sk_r.open(&enc, params, b"aad", &ct), Err(TAG_FAILED));
}
