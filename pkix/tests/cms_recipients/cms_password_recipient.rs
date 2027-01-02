//! CMS password recipients (RFC 5652 Section 6.2.4), read and written: the
//! content-encryption key under `id-alg-PWRI-KEK` (RFC 3211 Section 2.3) over AES and, read
//! only, triple-DES, and under the AES key wrap (RFC 3565 Section 2.5), its key-encryption
//! key from PBKDF2.
//!
//! The `OPENSSL_` messages are OpenSSL 3.0.13's, from `openssl cms -encrypt -binary -outform
//! DER -<cipher> -pwri_password secret` over [`CONTENT`], and the `BC_JAVA_` ones bc-java
//! 1.88's, from `tests/bc_java/CmsPasswordInterop.java`. Neither writes the AES key wrap
//! form, so the `KEY_WRAP_` messages were assembled by hand: the key-encryption key from
//! Python's `hashlib.pbkdf2_hmac`, the wrapped key from `openssl enc -id-aes<n>-wrap` and
//! the content from `openssl enc -aes-<n>-cbc`.
//!
//! The live checks run with `openssl` on the path, and with `BC_JAVA_CLASSPATH` naming
//! bc-java's provider, util and pkix jars and `java` (11 or later) on the path.
#![cfg(all(feature = "std", feature = "pbe"))]

use super::cms_common as common;

use std::io::{self, Write};
use std::process::{Command, Output, Stdio};

use bouncycastle_core::errors::{KeyMaterialError, MACError, RNGError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockIVEncryptionKey, FixedSeedRNG};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    BlockDecryptionKey, FromKeyMaterial, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::{BlockCipherEncryptor, RNG};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, ErrorKind, Null, OID, OctetString, decode_from_slice};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, AuthEnvelopedDataStreamWriter,
    AuthenticatedDataBuilder, AuthenticatedDataStreamReader, CMSError, ContentInfo,
    EnvelopedDataBuilder, EnvelopedDataStreamReader, EnvelopedDataStreamWriter, Recipient,
    RecipientIdentifier, RecipientInfo, StreamEvent, StreamInput,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESEncryptStreamKey, AESInputDecryptorProvider,
    AESKeyLen, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::mac::{
    HMACInputVerifier, HMACInputVerifierProvider, HMACOutputCalculator, InputMACVerifierProvider,
    MACHash, MIN_ITERATIONS, PBKDF2_params, PBKDF2Salt,
};
use bouncycastle_pkix::operator::oid as alg;
use bouncycastle_pkix::operator::pbe::{
    PBKDF2_AESKeyWrapper, PBKDF2_PWRI_KEKKeyWrapper, PBKDF2KeyUnwrapper, PasswordKeyWrapper,
};
use bouncycastle_pkix::operator::{
    AEADDecryptStreamKey, DecryptStreamKey, KeyUnwrapper, KeyWrapper, OutputEncryptor, Password,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::{Blocks, CBC};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::TDES3Key;
use common::{hex, oid, seq, set, split, tlv};

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

const OPENSSL_AES_128: &str = concat!(
    "3081e606092a864886f70d010703a081d83081d50201033172a370020100a01b06092a864886f70d01050c30",
    "0e0408f0373eee5843a9bf02020800302c060b2a864886f70d0109100309301d060960864801650304010204",
    "1022c9435b1b7d264fb11c3368fc409a3304206b4821bf9f33dba41d8f9a885bbb007135a23a3ab538e86307",
    "3517c137b1d315305c06092a864886f70d010701301d060960864801650304010204105340850257867c0574",
    "85471fd204f75c803095b83e93041a09e5b2b2e570fd770f8aa498a49cc88c575d9fdee6d51c9024529804b6",
    "8e66cb60af8855d0e93c5a97a8",
);
const OPENSSL_AES_192: &str = concat!(
    "3081e606092a864886f70d010703a081d83081d50201033172a370020100a01b06092a864886f70d01050c30",
    "0e04088706324d179e165d02020800302c060b2a864886f70d0109100309301d060960864801650304011604",
    "103b4501b2229f3f6deac8ff827e055edd04206da6ca51452b316108233b1d7b109d697910c0eae77638a2b9",
    "fd220f1b611543305c06092a864886f70d010701301d06096086480165030401160410f993f2aa5bac8266d1",
    "82ccc4f1d5bf008030497d2239fad5c55b315a7394e1b5e419920440be5ae1c506d7bfcd2b32243760008daa",
    "fd41dfd084e38e2ad667a10ef8",
);
const OPENSSL_AES_256: &str = concat!(
    "3081f806092a864886f70d010703a081ea3081e7020103318183a38180020100a01b06092a864886f70d0105",
    "0c300e04089a2af4871d30db2e02020800302c060b2a864886f70d0109100309301d06096086480165030401",
    "2a04105b83d8882ad528e3c8eabcdc8dac659904302659e9e523796135bcba7b860bce1d5c6bea3e6a1b4708",
    "175e0e1d6eed3b639848e54d51b0db44c57c6a18befacff689305c06092a864886f70d010701301d06096086",
    "4801650304012a0410ec09e71b0d839439d80ce382ed1976368030ebc14606d3b08b5e8f0b4dc3a942c23f93",
    "29ac780239d28a079c7dd468da2143a26a37f2019c315e68bf22306174a971",
);
const OPENSSL_TDES: &str = concat!(
    "3081d406092a864886f70d010703a081c63081c30201033169a367020100a01b06092a864886f70d01050c30",
    "0e04083ab59da2713ddae5020208003023060b2a864886f70d0109100309301406082a864886f70d03070408",
    "2ae1428100cbd58e0420e048872fb857b78759edc3191c1871d1466e838d7c1a425572589e27576491e63053",
    "06092a864886f70d010701301406082a864886f70d03070408eaf6593b5bf70c918030ca038fefb2545ac5dc",
    "50b1083b9f07984a1011e935218d583ca40f135f64d4f8a40d9148cc5d710e7de3ac49d9a706b7",
);
const BC_JAVA_TDES_KEK: &str = concat!(
    "308006092a864886f70d010703a0803080020103316da36b020100a02706092a864886f70d01050c301a0414",
    "d942b6df545f883e25b43cda0bf00510fdc3a306020204003023060b2a864886f70d0109100309301406082a",
    "864886f70d03070408d6938cf052b3387f0418b10e94b1b1d4b9e001cd0631efe3976191f5258b4f62055d30",
    "8006092a864886f70d010701301d06096086480165030401020410d957286c6b32324ddb6c641d64dac797a0",
    "800430c9da59d37ec19c9220cc6f885b459c7025415a42556fddcec5db370eb5f527942292f31b30e10a4000",
    "2040013d6c157300000000000000000000",
);
const BC_JAVA_AUTH_AES_256_KEK: &str = concat!(
    "3080060b2a864886f70d0109100117a0803080020100317ea37c020100a02706092a864886f70d01050c301a",
    "0414e040e537c58854b3bea4d56075f97d245b8d95f602020400302c060b2a864886f70d0109100309301d06",
    "0960864801650304012a04105c056007d3e6c53d83566ad6be53a99a04203f8ff0f304f4a80778a6fb0868c3",
    "ce36c7ba3cf012c1fa7ee9389211c662e204308006092a864886f70d010701301e0609608648016503040106",
    "3011040cadff9189948b1768db46e558020110a080042cde80a49ac43a4e7010cc4cd35990295a391368cc7e",
    "c05464ec52ff460058993022861c5fdf84107a6b3836e60000000004104b7002cbbf0c2eb227f8bd359ab8fb",
    "60000000000000",
);
const KEY_WRAP_SHA1: &str = concat!(
    "3081bd06092a864886f70d010703a081af3081ac0201033149a347020100a01b06092a864886f70d01050c30",
    "0e0408000102030405060702020800300b060960864801650304010504188b1dc22a89b48aa8c4bee5b39d8a",
    "09834a459032c278456b305c06092a864886f70d010701301d06096086480165030401020410202122232425",
    "262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca03831a1027d481189a873cb3d51d10e498",
    "6f02de96a7ef8c92e56638409559bf1f",
);
const KEY_WRAP_SHA1_NAMED: &str = concat!(
    "3081ce06092a864886f70d010703a081c03081bd020103315aa358020100a02c06092a864886f70d01050c30",
    "1f0408000102030405060702020800020110300c06082a864886f70d02070500300b06096086480165030401",
    "0504188b1dc22a89b48aa8c4bee5b39d8a09834a459032c278456b305c06092a864886f70d010701301d0609",
    "6086480165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca",
    "03831a1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);
const KEY_WRAP_SHA224: &str = concat!(
    "3081cb06092a864886f70d010703a081bd3081ba0201033157a355020100a02906092a864886f70d01050c30",
    "1c0408000102030405060702020800300c06082a864886f70d02080500300b06096086480165030401050418",
    "cc4837bcb78e666e46b2cedd2599bca8c0ac875a7a246fcb305c06092a864886f70d010701301d0609608648",
    "0165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca03831a",
    "1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);
const KEY_WRAP_SHA256: &str = concat!(
    "3081cb06092a864886f70d010703a081bd3081ba0201033157a355020100a02906092a864886f70d01050c30",
    "1c0408000102030405060702020800300c06082a864886f70d02090500300b06096086480165030401050418",
    "2b2b3566fe0779c9f0affbaa2454eb765f88da572b33fa86305c06092a864886f70d010701301d0609608648",
    "0165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca03831a",
    "1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);
const KEY_WRAP_SHA384_AES192: &str = concat!(
    "3081cb06092a864886f70d010703a081bd3081ba0201033157a355020100a02906092a864886f70d01050c30",
    "1c0408000102030405060702020800300c06082a864886f70d020a0500300b06096086480165030401190418",
    "7b252295998c737fbf3f7830cdc71707201e88c9df210f53305c06092a864886f70d010701301d0609608648",
    "0165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca03831a",
    "1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);
const KEY_WRAP_SHA512_AES256: &str = concat!(
    "3081ce06092a864886f70d010703a081c03081bd020103315aa358020100a02c06092a864886f70d01050c30",
    "1f0408000102030405060702020800020120300c06082a864886f70d020b0500300b06096086480165030401",
    "2d0418331171b09367d6d414376ee0fe4c689eec1ff3486aa9f273305c06092a864886f70d010701301d0609",
    "6086480165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca",
    "03831a1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);
/// A 24-octet key under `id-aes128-wrap`, for AES-192 content.
const KEY_WRAP_SHA1_CEK_24: &str = concat!(
    "3081c506092a864886f70d010703a081b73081b40201033151a34f020100a01b06092a864886f70d01050c30",
    "0e0408000102030405060702020800300b06096086480165030401050420d1f58feffd3d824fddf7465a5f66",
    "ad62e0ab9e194e5d41a72f9ad8539dbc887c305c06092a864886f70d010701301d0609608648016503040116",
    "0410202122232425262728292a2b2c2d2e2f803006603fbc310e9b3409a2b852ef84dbbd7ccf9dad356e64f4",
    "350cd76a735a695b07d94d471c39b720116d74e24df256eb",
);
/// A 32-octet key under `id-aes256-wrap`, for AES-256 content.
const KEY_WRAP_SHA256_AES256_CEK_32: &str = concat!(
    "3081db06092a864886f70d010703a081cd3081ca0201033167a365020100a02906092a864886f70d01050c30",
    "1c0408000102030405060702020800300c06082a864886f70d02090500300b060960864801650304012d0428",
    "670845fc458e173344d3033b8ed2ee35def1a41f8a3fda35d0eedc1c76ff974ef2134ded3d53014e305c0609",
    "2a864886f70d010701301d060960864801650304012a0410202122232425262728292a2b2c2d2e2f80302b59",
    "12428ad029d7d8033b9389114f7aac3ec9b15e2724fee6ee61b7f08eb75671a79561f60d321a016bb2b85f3d",
    "10b0",
);

/// The salt and the iteration count of the `KEY_WRAP_` messages.
const SALT: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
const ITERATIONS: u32 = 2048;
/// PBKDF2 under HMAC with SHA-1 over "secret", [`SALT`] and [`ITERATIONS`], 16 octets, from
/// Python's `hashlib.pbkdf2_hmac`.
const KEK: &str = "3074433fa5eb4ea8c46b31cbe757c0b9";
/// The content-encryption key of the `KEY_WRAP_` messages, as `openssl enc -d
/// -id-aes128-wrap` under [`KEK`] gives it from [`KEY_WRAP_SHA1`].
const CEK: &str = "101112131415161718191a1b1c1d1e1f";

const ID_PBKDF2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C];
const ID_HMAC_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07];
const ID_ALG_PWRI_KEK: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x09];
const ID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const ID_AES128_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05];
const DES_EDE3_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07];
const DES_CBC: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x07];

const FAILED: PKIXError = PKIXError::Cipher(SymmetricCipherError::DecryptionFailed);

fn password(text: &[u8]) -> Password {
    Password::from_bytes(text).unwrap()
}

fn identifier(ber: &[u8]) -> AlgorithmIdentifier<'_> {
    decode_from_slice(ber, &Config::BER).unwrap()
}

/// A PBKDF2 identifier over `salt` and `iterations`, then `rest` of its parameters.
fn pbkdf2(salt: &[u8], iterations: u32, rest: &[u8]) -> Vec<u8> {
    let count = iterations.to_be_bytes();
    let count = &count[count.iter().position(|b| *b != 0).unwrap_or(3)..];
    let count = if count[0] & 0x80 != 0 { [&[0][..], count].concat() } else { count.to_vec() };
    let parameters = [&tlv(0x04, salt)[..], &tlv(0x02, &count), rest].concat();
    seq(&[&oid(ID_PBKDF2), &tlv(0x30, &parameters)])
}

/// `id-alg-PWRI-KEK` over the cipher `cipher` names, with `iv`.
fn pwri_kek(cipher: &[u8], iv: &[u8]) -> Vec<u8> {
    seq(&[&oid(ID_ALG_PWRI_KEK), &seq(&[&oid(cipher), &tlv(0x04, iv)])])
}

/// RFC 3211 Section 2.3.1 over AES-128 under [`KEK`]: `formatted`, encrypted in CBC under
/// `iv` and again under the last block of that.
fn pwri_wrap(iv: &[u8; 16], formatted: &[u8]) -> Vec<u8> {
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey).unwrap();
    let key = AES128Key::<CBC<Blocks>>::from_key_material(&material).unwrap();
    let mut wrapped = formatted.to_vec();
    let (blocks, []) = wrapped.as_chunks_mut::<16>() else { panic!("whole blocks") };
    key.create_encryptor_iv(iv).do_encrypt_blocks_inplace(blocks).unwrap();
    let last = *blocks.last().unwrap();
    key.create_encryptor_iv(&last).do_encrypt_blocks_inplace(blocks).unwrap();
    wrapped
}

/// "CEK byte count || check value || CEK || padding" to `len` octets, the count as given.
fn formatted(count: u8, key: &[u8], len: usize) -> Vec<u8> {
    let mut block = vec![count, !key[0], !key[1], !key[2]];
    block.extend_from_slice(key);
    block.resize(len, 0x5A);
    block
}

/// What the unwrapper over "secret" makes of `wrapped` under [`KEK`]'s derivation and
/// `id-alg-PWRI-KEK` over AES-128 with a zero IV.
fn pwri_unwrap(wrapped: &[u8]) -> Result<Vec<u8>, PKIXError> {
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    unwrap(b"secret", &kdf, &wrap, wrapped)
}

fn unwrap(pw: &[u8], kdf: &[u8], wrap: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, PKIXError> {
    let pw = password(pw);
    let mut out = vec![0xAA; wrapped.len()];
    let result = PBKDF2KeyUnwrapper::new(&pw).unwrap_out(
        &identifier(kdf),
        &identifier(wrap),
        wrapped,
        &mut out,
    );
    if result.is_err() {
        assert!(out.iter().all(|b| *b == 0), "nothing is left in the output");
    }
    let len = result?;
    assert!(out[len..].iter().all(|b| *b == 0), "nothing follows the key");
    out.truncate(len);
    Ok(out)
}

/// A `pwri` entry of the three fields.
fn pwri(kdf: Option<&[u8]>, wrap: &[u8], wrapped: &[u8]) -> Vec<u8> {
    // "keyDerivationAlgorithm [0] KeyDerivationAlgorithmIdentifier OPTIONAL", implicitly
    // tagged, as the entry itself is under [3].
    let kdf = kdf.map(|kdf| tlv(0xA0, split(kdf).1)).unwrap_or_default();
    tlv(0xA3, &[&tlv(0x02, &[0])[..], &kdf, wrap, &tlv(0x04, wrapped)].concat())
}

/// `message`, an enveloped-data or authenticated-enveloped-data in DER with no originator
/// information, with `recipients` in place of its own: the content is under the same key.
fn with_recipients(message: &[u8], recipients: &[&[u8]]) -> Vec<u8> {
    let (_, info, _) = split(message);
    let (_, content_type, content) = split(info);
    let (_, data, _) = split(content);
    let (_, fields, _) = split(data);
    let (_, version, rest) = split(fields);
    let (_, _, rest) = split(rest);
    let data = seq(&[&tlv(0x02, version), &set(recipients), rest]);
    seq(&[&oid(content_type), &tlv(0xA0, &data)])
}

/// An authenticated-enveloped-data over [`CONTENT`] under AES-128-GCM, and its key.
fn auth_enveloped() -> (Vec<u8>, Vec<u8>) {
    let material = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap, &mut DefaultRNG::default()).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    let Some(Ok(RecipientInfo::KEK(recipient))) = enveloped.recipients().next() else {
        panic!("a kekri");
    };
    let mut key = vec![0u8; 16];
    let wrapped = recipient.encrypted_key.as_bytes();
    key_wrap.unwrap_out(&recipient.key_encryption_algorithm, wrapped, &mut key).unwrap();
    (message, key)
}

/// What the stream reader of an enveloped-data `message` makes of its first password
/// recipient: the error, if the content key is not recovered.
fn stream_key_error(message: &[u8], unwrapper: &PBKDF2KeyUnwrapper<'_>) -> Option<CMSError> {
    let mut scratch = [0u8; 512];
    let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
    assert!(matches!(reader.step(message, true).unwrap().event, StreamEvent::Header));
    let header = reader.header().unwrap();
    let recipient = header.password_recipients().next().unwrap().unwrap();
    header.stream_key(&recipient, unwrapper).err()
}

/// As [`stream_key_error`], of an authenticated-enveloped-data.
fn auth_stream_key_error(message: &[u8], unwrapper: &PBKDF2KeyUnwrapper<'_>) -> Option<CMSError> {
    let mut scratch = [0u8; 512];
    let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
    assert!(matches!(reader.step(message, true).unwrap().event, StreamEvent::Header));
    let header = reader.header().unwrap();
    let recipient = header.password_recipients().next().unwrap().unwrap();
    header.stream_key(&recipient, unwrapper).err()
}

/// The content of an authenticated-enveloped-data `message`, opened as its first password
/// recipient.
fn open_auth(message: &[u8], unwrapper: &PBKDF2KeyUnwrapper<'_>) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(message, &mut scratch)?;
    let enveloped = info.auth_enveloped_data()?;
    let recipient = enveloped.password_recipients().next().expect("a password recipient")?;
    let mut out = vec![0xFFu8; message.len()];
    let len = enveloped.decrypt_out(&recipient, unwrapper, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// The content of an enveloped-data `message`, opened as its one password recipient.
fn open_with(message: &[u8], unwrapper: &PBKDF2KeyUnwrapper<'_>) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(message, &mut scratch)?;
    let enveloped = info.enveloped_data()?;
    // RFC 5652 Section 6.1: "IF ... (any RecipientInfo structures include pwri) ... THEN
    // version is 3".
    assert_eq!(enveloped.version, 3);
    let mut recipients = enveloped.password_recipients();
    let recipient = recipients.next().expect("a password recipient")?;
    assert!(recipients.next().is_none());
    let RecipientInfo::Password(password) = recipient.info() else { panic!("a pwri") };
    assert_eq!(password.version, 0);
    let mut out = vec![0xFFu8; message.len()];
    let len = enveloped.decrypt_out(&recipient, unwrapper, &mut out)?;
    out.truncate(len);
    Ok(out)
}

fn open(message: &[u8], pw: &[u8]) -> Result<Vec<u8>, CMSError> {
    let pw = password(pw);
    open_with(message, &PBKDF2KeyUnwrapper::new(&pw))
}

/// `message` with the first `from` in it replaced by `to`, of the same length.
fn patched(message: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at = message.windows(from.len()).position(|w| w == from).expect("the octets to change");
    let mut out = message.to_vec();
    out[at..at + to.len()].copy_from_slice(to);
    out
}

/// RFC 3211 Section 3, the second set of values: a 256-bit key under triple-DES, its key
/// from 500 iterations of PBKDF2. (The first is under single DES, which is not served.)
#[test]
fn the_rfc_3211_triple_des_vector_unwraps() {
    let passphrase =
        b"All n-entities must communicate with other n-entities via n-1 entiteeheehees";
    let kdf = pbkdf2(&hex("1234567878563412"), 500, &[]);
    let wrap = pwri_kek(DES_EDE3_CBC, &hex("BAF1CA7931213C4E"));
    let wrapped = hex(concat!(
        "C03C514ABDB9E2C5AAC038572B5E24553876B377AAFB82EC",
        "A5A9D73F8AB143D9EC74E6CAD7DB260C",
    ));
    let key = hex("8C637D887223A2F965B566EB014B0FA5D52300A3F7EA40FFFC577203C71BAF3B");
    assert_eq!(unwrap(passphrase, &kdf, &wrap, &wrapped).unwrap(), key);

    assert_eq!(unwrap(&passphrase[1..], &kdf, &wrap, &wrapped), Err(FAILED));
}

#[test]
fn openssl_and_bc_java_messages_open() {
    for message in [OPENSSL_AES_128, OPENSSL_AES_192, OPENSSL_AES_256, BC_JAVA_TDES_KEK] {
        assert_eq!(open(&hex(message), b"secret").unwrap(), CONTENT);
    }
}

/// OpenSSL's key-encryption cipher is its content cipher, and triple-DES content is not
/// served: the key is recovered and the content decrypted here.
#[test]
fn an_openssl_triple_des_key_unwraps() {
    let message = hex(OPENSSL_TDES);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let recipient = enveloped.password_recipients().next().unwrap().unwrap();
    let RecipientInfo::Password(info) = recipient.info() else { panic!("a pwri") };
    let pw = password(b"secret");
    let mut key = [0u8; 32];
    let len = PBKDF2KeyUnwrapper::new(&pw)
        .unwrap_out(
            info.key_derivation_algorithm.as_ref().unwrap(),
            &info.key_encryption_algorithm,
            info.encrypted_key.as_bytes(),
            &mut key,
        )
        .unwrap();
    assert_eq!(len, 24);

    let content = &enveloped.encrypted_content_info;
    let Some(AlgorithmParameters::Unknown(iv)) = &content.content_encryption_algorithm.parameters
    else {
        panic!("an IV");
    };
    let iv: OctetString<'_> = iv.decode_as(&Config::DER).unwrap();
    let material =
        KeyMaterial::<24>::from_bytes_as_type(&key[..24], KeyType::SymmetricCipherKey).unwrap();
    let key = TDES3Key::<CBC<PKCS7>>::from_key_material_allow_weak(&material).unwrap();
    let ciphertext = content.encrypted_content.as_ref().unwrap().as_bytes();
    let mut plain = vec![0u8; ciphertext.len()];
    let len = key.decrypt_out(iv.as_bytes().try_into().unwrap(), ciphertext, &mut plain).unwrap();
    assert_eq!(&plain[..len], CONTENT);
}

#[test]
fn an_authenticated_enveloped_message_opens() {
    let message = hex(BC_JAVA_AUTH_AES_256_KEK);
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(&message, &mut scratch).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    // RFC 5083 Section 2.1: "It MUST be set to 0."
    assert_eq!(enveloped.version, 0);
    let recipient = enveloped.password_recipients().next().unwrap().unwrap();
    let mut out = vec![0u8; message.len()];
    let pw = password(b"secret");
    let len = enveloped.decrypt_out(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &mut out).unwrap();
    assert_eq!(&out[..len], CONTENT);

    let pw = password(b"Secret");
    assert_eq!(
        enveloped.decrypt_out(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &mut out),
        Err(CMSError::PKIX(FAILED))
    );
}

#[test]
fn the_stream_readers_find_the_password_recipient() {
    let pw = password(b"secret");
    let wrong = password(b"secrets");
    let provider = AESInputDecryptorProvider::new();
    for message in [OPENSSL_AES_128, BC_JAVA_TDES_KEK] {
        let message = hex(message);
        let mut scratch = [0u8; 512];
        let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
        let step = reader.step(&message, true).unwrap();
        assert!(matches!(step.event, StreamEvent::Header));
        let header = reader.header().unwrap();
        let recipient = header.password_recipients().next().unwrap().unwrap();
        assert!(
            header.stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &provider).is_ok()
        );
        assert_eq!(
            header.stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&wrong), &provider).err(),
            Some(CMSError::PKIX(FAILED))
        );
    }

    let message = hex(BC_JAVA_AUTH_AES_256_KEK);
    let mut scratch = [0u8; 512];
    let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
    let step = reader.step(&message, true).unwrap();
    assert!(matches!(step.event, StreamEvent::Header));
    let header = reader.header().unwrap();
    let recipient = header.password_recipients().next().unwrap().unwrap();
    assert!(header.stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &provider).is_ok());
    assert_eq!(
        header.stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&wrong), &provider).err(),
        Some(CMSError::PKIX(FAILED))
    );
}

/// The RFC 3565 form under each pseudorandom function and key wrap length: SHA-1 by an
/// absent `prf` and by name, and a `keyLength` that is the key wrap's.
#[test]
fn aes_key_wrap_messages_open() {
    for message in [
        KEY_WRAP_SHA1,
        KEY_WRAP_SHA1_NAMED,
        KEY_WRAP_SHA224,
        KEY_WRAP_SHA256,
        KEY_WRAP_SHA384_AES192,
        KEY_WRAP_SHA512_AES256,
        KEY_WRAP_SHA1_CEK_24,
        KEY_WRAP_SHA256_AES256_CEK_32,
    ] {
        assert_eq!(open(&hex(message), b"secret").unwrap(), CONTENT);
    }

    // The longer keys, as they were wrapped.
    for (message, key) in [
        (KEY_WRAP_SHA1_CEK_24, (0x30..0x48).collect::<Vec<u8>>()),
        (KEY_WRAP_SHA256_AES256_CEK_32, (0x50..0x70).collect()),
    ] {
        let message = hex(message);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        let recipient = enveloped.password_recipients().next().unwrap().unwrap();
        let RecipientInfo::Password(info) = recipient.info() else { panic!("a pwri") };
        let pw = password(b"secret");
        let mut out = [0xAAu8; 40];
        let len = PBKDF2KeyUnwrapper::new(&pw)
            .unwrap_out(
                info.key_derivation_algorithm.as_ref().unwrap(),
                &info.key_encryption_algorithm,
                info.encrypted_key.as_bytes(),
                &mut out,
            )
            .unwrap();
        assert_eq!(out[..len], key);
        assert!(out[len..].iter().all(|b| *b == 0), "nothing follows the key");
    }
}

/// A salt of no octets is a salt: the key is PBKDF2's over it, here from Python's
/// `hashlib.pbkdf2_hmac`.
#[test]
fn an_empty_salt_is_taken() {
    let kek = hex("0e5da366d9a059ac416e8486f2b87019");
    let material = KeyMaterial::<16>::from_bytes_as_type(&kek, KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let mut wrapped = [0u8; 24];
    key_wrap.wrap_out(&mut DefaultRNG::default(), &[7; 16], &mut wrapped).unwrap();
    let wrap = seq(&[&oid(ID_AES128_WRAP)]);
    assert_eq!(unwrap(b"secret", &pbkdf2(&[], ITERATIONS, &[]), &wrap, &wrapped).unwrap(), [7; 16]);
    assert_eq!(unwrap(b"secret", &pbkdf2(&SALT, ITERATIONS, &[]), &wrap, &wrapped), Err(FAILED));
}

/// A message for a key-transport recipient and a password recipient: each lookup finds its
/// own kind and passes over the other, whichever is first.
#[test]
fn a_password_recipient_beside_a_key_transport_recipient() {
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let by_password = pwri(Some(&kdf), &wrap, &pwri_wrap(&[0; 16], &formatted(16, &hex(CEK), 32)));
    // "KeyTransRecipientInfo ::= SEQUENCE { version CMSVersion, rid RecipientIdentifier,
    // keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier, encryptedKey EncryptedKey }",
    // its `rid` a subjectKeyIdentifier and its key no key.
    const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let by_key = seq(&[
        &tlv(0x02, &[2]),
        &tlv(0x80, b"ktri-1"),
        &seq(&[&oid(RSA_ENCRYPTION), &[0x05, 0x00]]),
        &tlv(0x04, &[0x5A; 64]),
    ]);
    let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"ktri-1"));
    let other = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"ktri-2"));
    let pw = password(b"secret");
    let unwrapper = PBKDF2KeyUnwrapper::new(&pw);

    for recipients in [[&by_password[..], &by_key], [&by_key, &by_password]] {
        let message = with_recipients(&hex(KEY_WRAP_SHA1), &recipients);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        assert_eq!(enveloped.recipients().count(), 2);

        let found = enveloped.recipient_for(&named).unwrap();
        assert!(matches!(found.info(), RecipientInfo::KeyTrans(_)));
        assert_eq!(enveloped.recipient_for(&other).err(), Some(CMSError::NoRecipient));
        assert_eq!(enveloped.recipient_for_kek(b"ktri-1").err(), Some(CMSError::NoRecipient));
        // The password does not open the key-transport entry.
        let mut out = [0u8; 256];
        assert_eq!(
            enveloped.decrypt_out(&found, &unwrapper, &mut out),
            Err(CMSError::UnsupportedRecipient)
        );

        // `open_with` finds one password recipient and no second.
        assert_eq!(open_with(&message, &unwrapper).unwrap(), CONTENT);

        // The stream reader's lookups are the same.
        let mut scratch = [0u8; 512];
        let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
        assert!(matches!(reader.step(&message, true).unwrap().event, StreamEvent::Header));
        let header = reader.header().unwrap();
        let found = header.recipient_for(&named).unwrap();
        assert!(matches!(found.info(), RecipientInfo::KeyTrans(_)));
        let mut by_password = header.password_recipients();
        let found = by_password.next().unwrap().unwrap();
        assert!(matches!(found.info(), RecipientInfo::Password(_)));
        assert!(by_password.next().is_none());
    }
}

/// A source that gives `feed` octets a call.
struct Trickle<'a>(&'a [u8], usize);

impl io::Read for Trickle<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = self.1.min(out.len()).min(self.0.len());
        let (now, later) = self.0.split_at(len);
        out[..len].copy_from_slice(now);
        self.0 = later;
        Ok(len)
    }
}

/// The content of an enveloped-data `message` that arrives `feed` octets at a time, read
/// as a stream and decrypted as its first password recipient.
fn stream_open(message: &[u8], pw: &[u8], feed: usize) -> io::Result<Vec<u8>> {
    let pw = password(pw);
    let mut scratch = [0u8; 512];
    let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
    let mut input = StreamInput::new(Trickle(message, feed), 16);
    input.read_header(&mut reader)?;
    let key = {
        let header = reader.header().map_err(io::Error::other)?;
        let recipient = header.password_recipients().next().unwrap().unwrap();
        let provider = AESInputDecryptorProvider::new();
        header
            .stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &provider)
            .map_err(io::Error::other)?
    };
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    while let Some(piece) = input.read_decrypted(&mut reader, &mut stream)? {
        plain.extend_from_slice(piece);
    }
    plain.extend_from_slice(input.finish_decrypted(&reader, stream)?);
    Ok(plain)
}

/// As [`stream_open`], of an authenticated-enveloped-data.
fn stream_open_auth(message: &[u8], pw: &[u8], feed: usize) -> io::Result<Vec<u8>> {
    let pw = password(pw);
    let mut scratch = [0u8; 512];
    let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
    let mut input = StreamInput::new(Trickle(message, feed), 16);
    input.read_header(&mut reader)?;
    let key = {
        let header = reader.header().map_err(io::Error::other)?;
        let recipient = header.password_recipients().next().unwrap().unwrap();
        let provider = AESInputDecryptorProvider::new();
        header
            .stream_key_with(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &provider)
            .map_err(io::Error::other)?
    };
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    while let Some(piece) = input.read_decrypted(&mut reader, &mut stream)? {
        plain.extend_from_slice(piece);
    }
    plain.extend_from_slice(input.finish_decrypted(&reader, stream)?);
    Ok(plain)
}

/// The error a stream reading failed with, if it is the CMS reader's.
fn cms_error(error: io::Error) -> Option<CMSError> {
    error.into_inner()?.downcast::<CMSError>().ok().map(|e| *e)
}

/// OpenSSL's and bc-java's messages, definite and indefinite, read whole as streams that
/// arrive a little at a time.
#[test]
fn messages_decrypt_as_streams() {
    for feed in [1, 7, 64] {
        for message in [
            OPENSSL_AES_128,
            OPENSSL_AES_192,
            OPENSSL_AES_256,
            BC_JAVA_TDES_KEK,
            KEY_WRAP_SHA256,
            KEY_WRAP_SHA256_AES256_CEK_32,
        ] {
            assert_eq!(stream_open(&hex(message), b"secret", feed).unwrap(), CONTENT, "{feed}");
        }
        let message = hex(BC_JAVA_AUTH_AES_256_KEK);
        assert_eq!(stream_open_auth(&message, b"secret", feed).unwrap(), CONTENT, "{feed}");
    }
    let wrong = stream_open(&hex(BC_JAVA_TDES_KEK), b"Secret", 7).unwrap_err();
    assert_eq!(cms_error(wrong), Some(CMSError::PKIX(FAILED)));
    let wrong = stream_open_auth(&hex(BC_JAVA_AUTH_AES_256_KEK), b"Secret", 7).unwrap_err();
    assert_eq!(cms_error(wrong), Some(CMSError::PKIX(FAILED)));
}

#[test]
fn a_wrong_password_and_a_damaged_key_are_refused_alike() {
    for message in [OPENSSL_AES_128, BC_JAVA_TDES_KEK, KEY_WRAP_SHA256] {
        let message = hex(message);
        let wrong = open(&message, b"Secret").unwrap_err();
        // The last octet of the encrypted key, which the content's identifier follows.
        let at = message.windows(4).rposition(|w| w == [0x06, 0x09, 0x2A, 0x86]).unwrap() - 3;
        let mut damaged = message.clone();
        damaged[at] ^= 1;
        assert_eq!(open(&damaged, b"secret").unwrap_err(), wrong);
        assert!(matches!(wrong, CMSError::PKIX(PKIXError::Cipher(_))), "{wrong:?}");
    }
    assert_eq!(open(&hex(OPENSSL_AES_128), b"Secret"), Err(CMSError::PKIX(FAILED)));
}

#[test]
fn the_iteration_count_is_held_to_the_maximum() {
    let pw = password(b"secret");
    for message in [OPENSSL_AES_128, KEY_WRAP_SHA256] {
        let message = hex(message);
        let limited = PBKDF2KeyUnwrapper::new(&pw).with_max_iterations(ITERATIONS - 1);
        assert_eq!(
            open_with(&message, &limited),
            Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy))
        );
        let limited = PBKDF2KeyUnwrapper::new(&pw).with_max_iterations(ITERATIONS);
        assert_eq!(open_with(&message, &limited).unwrap(), CONTENT);
    }

    // Refused before any derivation: this many iterations would not return.
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &[7; 16], 32));
    for wrap in [pwri_kek(ID_AES128_CBC, &[0; 16]), seq(&[&oid(ID_AES128_WRAP)])] {
        let kdf = pbkdf2(&SALT, u32::MAX, &[]);
        assert_eq!(unwrap(b"secret", &kdf, &wrap, &wrapped), Err(PKIXError::NotAcceptedByPolicy));
        let kdf = pbkdf2(&SALT, 1_000_001, &[]);
        assert_eq!(unwrap(b"secret", &kdf, &wrap, &wrapped), Err(PKIXError::NotAcceptedByPolicy));
    }
}

/// The iteration limit is looked at first, then the algorithms and the lengths, and only
/// then is anything derived: each refusal here is of a count whose derivation would not
/// return.
#[test]
fn nothing_is_derived_for_a_key_that_cannot_unwrap() {
    let pw = password(b"secret");
    let unhurried = PBKDF2KeyUnwrapper::new(&pw).with_max_iterations(u32::MAX);
    let kdf = pbkdf2(&SALT, u32::MAX, &[]);
    let unwrap = |unwrapper: &PBKDF2KeyUnwrapper<'_>, kdf: &[u8], wrap: &[u8], len, out_len| {
        let mut out = vec![0xAA; out_len];
        let (kdf, wrap) = (identifier(kdf), identifier(wrap));
        let result = unwrapper.unwrap_out(&kdf, &wrap, &[0x5A; 64][..len], &mut out);
        assert!(out.iter().all(|b| *b == 0), "nothing is left in the output");
        result.map_err(|e| match e {
            PKIXError::Cipher(e) => e,
            other => panic!("{other:?}"),
        })
    };
    let aes_wrap = seq(&[&oid(ID_AES128_WRAP)]);
    let pwri_aes = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let pwri_tdes = pwri_kek(DES_EDE3_CBC, &[0; 8]);
    // Lengths no wrapped key has, then the shortest one with an output too short for it.
    for (wrap, not_a_key, shortest, needed) in [
        (&aes_wrap, &[0, 8, 16, 23, 25, 31][..], 24, 16),
        (&pwri_aes, &[0, 16, 31, 33, 47], 32, 32),
        (&pwri_tdes, &[0, 8, 15, 17, 31], 16, 16),
    ] {
        for len in not_a_key {
            let result = unwrap(&unhurried, &kdf, wrap, *len, 64);
            assert!(
                matches!(result, Err(SymmetricCipherError::InvalidInputLength(_))),
                "{len} octets: {result:?}"
            );
        }
        assert_eq!(
            unwrap(&unhurried, &kdf, wrap, shortest, needed - 1),
            Err(SymmetricCipherError::OutputBufferTooSmall(needed))
        );
    }

    // A key-encryption algorithm and a keyLength that are not served.
    let refused = |kdf: &[u8], wrap: &[u8]| {
        let mut out = [0u8; 64];
        unhurried.unwrap_out(&identifier(kdf), &identifier(wrap), &[0x5A; 32], &mut out)
    };
    assert_eq!(refused(&kdf, &pwri_kek(DES_CBC, &[0; 8])), Err(PKIXError::AlgorithmMismatch));
    let length = pbkdf2(&SALT, u32::MAX, &tlv(0x02, &[24]));
    assert_eq!(refused(&length, &pwri_aes), Err(PKIXError::AlgorithmMismatch));

    // Over the limit, whatever else is wrong with the entry.
    let limited = PBKDF2KeyUnwrapper::new(&pw);
    let kdf = pbkdf2(&SALT, 1_000_001, &tlv(0x02, &[24]));
    for wrap in [&aes_wrap, &pwri_aes, &pwri_kek(DES_CBC, &[0; 8])] {
        let mut out = [0u8; 4];
        assert_eq!(
            limited.unwrap_out(&identifier(&kdf), &identifier(wrap), &[0x5A; 7], &mut out),
            Err(PKIXError::NotAcceptedByPolicy)
        );
    }
}

#[test]
fn the_key_derivation_is_held_to_what_is_served() {
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &[7; 16], 32));
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    assert_eq!(unwrap(b"secret", &kdf, &wrap, &wrapped).unwrap(), [7; 16]);

    // Not PBKDF2, and PBKDF2 without parameters.
    let other = seq(&[&oid(ID_HMAC_WITH_SHA1), &kdf[13..]]);
    assert_eq!(unwrap(b"secret", &other, &wrap, &wrapped), Err(PKIXError::AlgorithmMismatch));
    let bare = seq(&[&oid(ID_PBKDF2)]);
    assert_eq!(unwrap(b"secret", &bare, &wrap, &wrapped), Err(PKIXError::AlgorithmMismatch));

    // A keyLength that is the key-encryption key's, and ones that are not.
    let length = |len: u8| pbkdf2(&SALT, ITERATIONS, &tlv(0x02, &[len]));
    assert_eq!(unwrap(b"secret", &length(16), &wrap, &wrapped).unwrap(), [7; 16]);
    for len in [15, 17, 24, 32] {
        assert_eq!(
            unwrap(b"secret", &length(len), &wrap, &wrapped),
            Err(PKIXError::AlgorithmMismatch)
        );
    }
    let tdes = pwri_kek(DES_EDE3_CBC, &[0; 8]);
    assert_eq!(unwrap(b"secret", &length(24), &tdes, &wrapped), Err(FAILED));
    assert_eq!(unwrap(b"secret", &length(16), &tdes, &wrapped), Err(PKIXError::AlgorithmMismatch));

    // HMAC with SHA-1 by name, with NULL parameters or none; nothing else as its parameters,
    // and no other function than SHA-1's and SHA-2's.
    let prf =
        |parameters: &[u8]| pbkdf2(&SALT, ITERATIONS, &seq(&[&oid(ID_HMAC_WITH_SHA1), parameters]));
    assert_eq!(unwrap(b"secret", &prf(&[0x05, 0x00]), &wrap, &wrapped).unwrap(), [7; 16]);
    assert_eq!(unwrap(b"secret", &prf(&[]), &wrap, &wrapped).unwrap(), [7; 16]);
    assert_eq!(
        unwrap(b"secret", &prf(&[0x04, 0x00]), &wrap, &wrapped),
        Err(PKIXError::AlgorithmMismatch)
    );
    let md5 = pbkdf2(
        &SALT,
        ITERATIONS,
        &seq(&[
            &oid(&ID_HMAC_WITH_SHA1[..7].iter().copied().chain([6]).collect::<Vec<_>>()),
            &[0x05, 0x00],
        ]),
    );
    assert_eq!(unwrap(b"secret", &md5, &wrap, &wrapped), Err(PKIXError::AlgorithmMismatch));
}

/// "iterationCount INTEGER (1..MAX), keyLength INTEGER (1..MAX) OPTIONAL" (RFC 8018
/// Appendix A.2): parameters that are not a `PBKDF2-params` are refused as they are decoded.
#[test]
fn pbkdf2_parameters_that_do_not_decode_are_refused() {
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &[7; 16], 32));
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let parameters = |fields: &[&[u8]]| seq(&[&oid(ID_PBKDF2), &seq(fields)]);
    let salt = tlv(0x04, &SALT);
    let count = tlv(0x02, &[0x08, 0x00]);
    assert_eq!(unwrap(b"secret", &parameters(&[&salt, &count]), &wrap, &wrapped).unwrap(), [7; 16]);
    // In BER, the salt's length in the long form: read as the same parameters in DER.
    let long = [&[0x04, 0x81][..], &salt[1..]].concat();
    assert_eq!(unwrap(b"secret", &parameters(&[&long, &count]), &wrap, &wrapped).unwrap(), [7; 16]);
    let refused = |fields: &[&[u8]], what: &str| {
        let result = unwrap(b"secret", &parameters(fields), &wrap, &wrapped);
        assert!(matches!(result, Err(PKIXError::ASN1(_))), "{what}: {result:?}");
    };
    refused(&[&salt, &tlv(0x02, &[0])], "an iteration count of 0");
    refused(&[&salt, &tlv(0x02, &[0xFF])], "a negative iteration count");
    refused(&[&salt, &tlv(0x02, &[1, 0, 0, 0, 0])], "an iteration count of 2^32");
    refused(&[&salt, &count, &tlv(0x02, &[0])], "a keyLength of 0");
    refused(&[&salt, &count, &tlv(0x02, &[0xFF])], "a negative keyLength");
    refused(&[&salt], "no iteration count");
    refused(&[&count], "no salt");
    refused(&[&salt, &count, &tlv(0x04, &[])], "a field that is not one of the four");
    let prf = seq(&[&oid(ID_HMAC_WITH_SHA1), &[0x05, 0x00]]);
    refused(&[&salt, &count, &prf, &tlv(0x02, &[16])], "a keyLength after the prf");
    refused(&[&salt, &count, &tlv(0x02, &[16]), &prf, &[0x05, 0x00]], "a field after the prf");
}

#[test]
fn the_key_encryption_algorithm_is_held_to_what_is_served() {
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &[7; 16], 32));
    let refused = |wrap: &[u8]| {
        assert_eq!(unwrap(b"secret", &kdf, wrap, &wrapped), Err(PKIXError::AlgorithmMismatch));
    };
    // An IV that is not the cipher's block, for AES and for triple-DES.
    refused(&pwri_kek(ID_AES128_CBC, &[0; 8]));
    refused(&pwri_kek(ID_AES128_CBC, &[0; 17]));
    refused(&pwri_kek(DES_EDE3_CBC, &[0; 16]));
    refused(&pwri_kek(DES_EDE3_CBC, &[0; 7]));
    // Single DES, which RFC 3211's first test vector is over.
    refused(&pwri_kek(DES_CBC, &[0; 8]));
    // No cipher, a cipher with no IV, and one whose parameters are not an octet string.
    refused(&seq(&[&oid(ID_ALG_PWRI_KEK)]));
    refused(&seq(&[&oid(ID_ALG_PWRI_KEK), &seq(&[&oid(ID_AES128_CBC)])]));
    refused(&seq(&[&oid(ID_ALG_PWRI_KEK), &seq(&[&oid(ID_AES128_CBC), &[0x05, 0x00]])]));
    refused(&seq(&[&oid(ID_ALG_PWRI_KEK), &[0x05, 0x00]]));
    // RFC 3565 Section 2.5: "The keyEncryptionAlgorithm parameters field MUST be absent."
    refused(&seq(&[&oid(ID_AES128_WRAP), &[0x05, 0x00]]));
    // A content cipher is not a key wrap.
    refused(&seq(&[&oid(ID_AES128_CBC), &tlv(0x04, &[0; 16])]));
}

/// The verifier an authenticated-data's password recipient gets from `provider`, by the
/// reader of the whole message and by the stream reader.
fn mac_verifiers<P: InputMACVerifierProvider>(
    message: &[u8],
    pw: &[u8],
    provider: &P,
) -> [Result<(), CMSError>; 2] {
    let pw = password(pw);
    let unwrapper = PBKDF2KeyUnwrapper::new(&pw);
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let recipient = data.password_recipients().next().unwrap().unwrap();
    let whole = data.verify_with(&recipient, &unwrapper, provider).map(|_| ());

    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    assert!(matches!(reader.step(message, true).unwrap().event, StreamEvent::Header));
    let header = reader.header().unwrap();
    let recipient = header.password_recipients().next().unwrap().unwrap();
    let stream = header.verifier_with(&recipient, &unwrapper, provider).map(|_| ());
    [whole, stream]
}

/// RFC 3211 Section 2.3.2, step 1a: a key that is not one of the algorithm's means "the
/// KEK was invalid". For an authenticated-data the algorithm is the MAC, so a key its
/// provider refuses for its length is reported as a wrong password is, under the right
/// one.
#[test]
fn a_key_the_mac_does_not_take_is_a_wrong_password() {
    let mut rng = DefaultRNG::default();
    let failed = || [Err(CMSError::PKIX(FAILED)), Err(CMSError::PKIX(FAILED))];

    // A key longer than any here and one shorter than the format carries, wrapped by
    // hand under "secret" in place of the recipient of a message.
    let material = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator);
    builder.add_kek_recipient(b"kek-1", &key_wrap, &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let provider = HMACInputVerifierProvider::new();
    for (key_len, wrapped_len) in [(72, 80), (65, 80), (8, 32)] {
        let wrapped =
            pwri_wrap(&[0; 16], &formatted(key_len as u8, &vec![7; key_len], wrapped_len));
        let message = with_recipients(&message, &[&pwri(Some(&kdf), &wrap, &wrapped)]);
        assert_eq!(mac_verifiers(&message, b"secret", &provider), failed());
    }
    // A key of zeros, which HMAC takes, is not given to it.
    let wrapped = pwri_wrap(&[0; 16], &formatted(64, &[0; 64], 80));
    let zeros = with_recipients(&message, &[&pwri(Some(&kdf), &wrap, &wrapped)]);
    assert_eq!(mac_verifiers(&zeros, b"secret", &provider), failed());
    // A key of a length the MAC takes is given to it.
    let wrapped = pwri_wrap(&[0; 16], &formatted(64, &[7; 64], 80));
    let taken = with_recipients(&message, &[&pwri(Some(&kdf), &wrap, &wrapped)]);
    let [whole, stream] = mac_verifiers(&taken, b"secret", &provider);
    assert_eq!(whole, Err(CMSError::PKIX(PKIXError::MAC(MACError::VerificationFailed))));
    assert_eq!(stream, Ok(()));

    // A provider that takes a 48-octet key alone, given the 32-octet key of a message.
    struct Only48;
    impl InputMACVerifierProvider for Only48 {
        type Verifier = HMACInputVerifier;

        fn get(
            &self,
            algorithm: &AlgorithmIdentifier<'_>,
            key: &[u8],
        ) -> Result<HMACInputVerifier, PKIXError> {
            if key.len() != 48 {
                return Err(PKIXError::NotAcceptedByPolicy);
            }
            HMACInputVerifierProvider::new().get(algorithm, key)
        }
    }
    let pw = password(b"a longer secret");
    for pwri_kek in [true, false] {
        let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
        let (mut parameters, mut scratch) = ([0u8; 64], [0u8; 512]);
        let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator);
        if pwri_kek {
            let wrapper = PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 32>::new(
                &pw, &SALT, MIN_ITERATIONS, &mut parameters,
            );
            builder.add_password_recipient(&wrapper.unwrap(), &mut rng).unwrap();
        } else {
            let wrapper = PBKDF2_AESKeyWrapper::<SHA256, 32>::new(
                &pw, &SALT, MIN_ITERATIONS, &mut parameters,
            );
            builder.add_password_recipient(&wrapper.unwrap(), &mut rng).unwrap();
        }
        let message = builder.finish(CONTENT).unwrap();
        assert_eq!(mac_verifiers(&message, b"a longer secret", &provider), [Ok(()), Ok(())]);
        assert_eq!(mac_verifiers(&message, b"a longer secret", &Only48), failed());
    }
}

/// RFC 3211 Section 2.3.2's checks, each alone.
#[test]
fn a_pwri_kek_key_is_held_to_its_format() {
    let key: Vec<u8> = (0x40..0x60).collect();
    assert_eq!(
        pwri_unwrap(&pwri_wrap(&[0; 16], &formatted(16, &key[..16], 32))).unwrap(),
        key[..16]
    );
    // The longest key for the wrapped key's length; the shortest is the first.
    assert_eq!(
        pwri_unwrap(&pwri_wrap(&[0; 16], &formatted(28, &key[..28], 32))).unwrap(),
        key[..28]
    );

    // "If the CEK byte count is less than the minimum allowed key size ... or greater than
    // the wrapped CEK length".
    for count in [0, 1, 4, 5, 15, 29, 30, 32, 33, 0x80, 0xFF] {
        let wrapped = pwri_wrap(&[0; 16], &formatted(count, &key[..28], 32));
        assert_eq!(pwri_unwrap(&wrapped), Err(FAILED), "a count of {count}");
    }
    // "If the bitwise complement of the key check value doesn't match the first three bytes
    // of the key".
    for (octet, bit) in [(1, 0x01), (1, 0x80), (2, 0x01), (2, 0x80), (3, 0x01), (3, 0x80)] {
        let mut block = formatted(16, &key[..16], 32);
        block[octet] ^= bit;
        assert_eq!(pwri_unwrap(&pwri_wrap(&[0; 16], &block)), Err(FAILED), "octet {octet}");
    }
    // The check value is of the key as it was wrapped, under the IV named.
    let mut iv = [0u8; 16];
    iv[1] = 1;
    let wrapped = pwri_wrap(&iv, &formatted(16, &key[..16], 32));
    assert_eq!(pwri_unwrap(&wrapped), Err(FAILED));

    // "a multiple of the KEK block length and at least two KEK cipher blocks long".
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &key[..16], 48));
    for len in [0, 1, 15, 16, 17, 31, 33, 40, 47] {
        assert!(
            matches!(
                pwri_unwrap(&wrapped[..len]),
                Err(PKIXError::Cipher(SymmetricCipherError::InvalidInputLength(_)))
            ),
            "{len} octets"
        );
    }
    assert_eq!(pwri_unwrap(&wrapped).unwrap(), key[..16]);

    // The output holds the wrapped key while it is unwrapped.
    let pw = password(b"secret");
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let mut short = [0xAAu8; 47];
    assert_eq!(
        PBKDF2KeyUnwrapper::new(&pw).unwrap_out(
            &identifier(&kdf),
            &identifier(&wrap),
            &wrapped,
            &mut short
        ),
        Err(PKIXError::Cipher(SymmetricCipherError::OutputBufferTooSmall(48)))
    );
    assert_eq!(short, [0; 47]);
}

#[test]
fn an_entry_is_held_to_its_version_and_its_kind() {
    let message = hex(OPENSSL_AES_128);
    // "It MUST always be 0": the version is the first field of the [3].
    let versioned =
        patched(&message, &[0xA3, 0x70, 0x02, 0x01, 0x00], &[0xA3, 0x70, 0x02, 0x01, 0x01]);
    let Err(CMSError::ASN1(e)) = open_never_reading_version(&versioned) else {
        panic!("a version of 1 is refused");
    };
    assert_eq!(*e.kind(), ErrorKind::ConstraintViolated);

    // A key wrap does not open a password entry, nor a password a key-encryption-key one.
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let recipient = enveloped.password_recipients().next().unwrap().unwrap();
    let material = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let mut out = [0u8; 256];
    assert_eq!(
        enveloped.decrypt_out(&recipient, &key_wrap, &mut out),
        Err(CMSError::UnsupportedRecipient)
    );
    assert_eq!(enveloped.recipient_for_kek(b"kek-1").err(), Some(CMSError::NoRecipient));

    // An entry made by hand from the message's is the same entry.
    let by_hand: Recipient<'_> = enveloped.recipients().next().unwrap().unwrap().into();
    let pw = password(b"secret");
    let len = enveloped.decrypt_out(&by_hand, &PBKDF2KeyUnwrapper::new(&pw), &mut out).unwrap();
    assert_eq!(&out[..len], CONTENT);
}

/// RFC 5652 Section 6.2.4: "If this field is absent, the key-encryption key is supplied from
/// an external source", which a password is not.
#[test]
fn an_entry_with_no_key_derivation_is_refused() {
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let wrapped = pwri_wrap(&[0; 16], &formatted(16, &hex(CEK), 32));
    let message = hex(KEY_WRAP_SHA1);
    let with = |kdf| with_recipients(&message, &[&pwri(kdf, &wrap, &wrapped)]);
    assert_eq!(open(&with(Some(&kdf)), b"secret").unwrap(), CONTENT);
    assert_eq!(open(&with(None), b"secret"), Err(CMSError::PKIX(PKIXError::AlgorithmMismatch)));
}

/// RFC 3211 Section 2.3.2, step 1a: a count "not valid for the CEK algorithm (eg not 16 or
/// 24 bytes for triple DES)" means "the KEK was invalid". A key that unwraps and is not the
/// content cipher's length is refused as a wrong password is, by each of the four readers.
#[test]
fn a_key_that_is_not_the_content_ciphers_is_refused_as_a_wrong_password_is() {
    let kdf = pbkdf2(&SALT, ITERATIONS, &[]);
    let wrap = pwri_kek(ID_AES128_CBC, &[0; 16]);
    let pw = password(b"secret");
    let unwrapper = PBKDF2KeyUnwrapper::new(&pw);
    // The message's key, and the same with more after it, under the count given: one under
    // 16 is no key to the unwrapper, and one over it is none to the cipher.
    let entry = |key: &[u8], count: usize| {
        let longer = [key, &[0x33; 12]].concat();
        let block = formatted(count as u8, &longer[..count], 32);
        pwri(Some(&kdf), &wrap, &pwri_wrap(&[0; 16], &block))
    };

    let message = hex(KEY_WRAP_SHA1);
    let with = |count| with_recipients(&message, &[&entry(&hex(CEK), count)]);
    assert_eq!(open_with(&with(16), &unwrapper).unwrap(), CONTENT);
    assert_eq!(stream_key_error(&with(16), &unwrapper), None);
    for count in [5, 15, 17, 24, 28] {
        assert_eq!(open_with(&with(count), &unwrapper), Err(CMSError::PKIX(FAILED)), "{count}");
        assert_eq!(stream_key_error(&with(count), &unwrapper), Some(CMSError::PKIX(FAILED)));
    }

    // A key of zeros, which the unwrapper of a device that wrote nothing would leave.
    let zeros =
        |length| pwri(Some(&kdf), &wrap, &pwri_wrap(&[0; 16], &formatted(length, &[0; 32], 32)));
    let zero_key = with_recipients(&message, &[&zeros(16)]);
    assert_eq!(open_with(&zero_key, &unwrapper), Err(CMSError::PKIX(FAILED)));
    assert_eq!(stream_key_error(&zero_key, &unwrapper), Some(CMSError::PKIX(FAILED)));

    // A key longer than any content cipher's, in a wrapped key long enough to hold it.
    let long_entry = |count: usize| {
        let longer = [&hex(CEK)[..], &[0x33; 80]].concat();
        let block = formatted(count as u8, &longer[..count], 96);
        pwri(Some(&kdf), &wrap, &pwri_wrap(&[0; 16], &block))
    };
    for count in [48, 64, 65, 80, 92] {
        let message = with_recipients(&message, &[&long_entry(count)]);
        assert_eq!(open_with(&message, &unwrapper), Err(CMSError::PKIX(FAILED)), "{count}");
        assert_eq!(stream_key_error(&message, &unwrapper), Some(CMSError::PKIX(FAILED)));
    }

    // A content algorithm that is not served is that, whatever the key's length: AES-128
    // in OFB (2.16.840.1.101.3.4.1.3) for the message's CBC (.2).
    let cbc = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10];
    let ofb = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x03, 0x04, 0x10];
    let unserved = patched(&message, &cbc, &ofb);
    let mismatch = || CMSError::PKIX(PKIXError::AlgorithmMismatch);
    let zero_key = with_recipients(&unserved, &[&zeros(16)]);
    assert_eq!(open_with(&zero_key, &unwrapper), Err(mismatch()));
    for count in [16, 24, 64, 65, 92] {
        let message = with_recipients(&unserved, &[&long_entry(count)]);
        assert_eq!(open_with(&message, &unwrapper), Err(mismatch()), "{count}");
        assert_eq!(stream_key_error(&message, &unwrapper), Some(mismatch()), "{count}");
    }

    let (message, key) = auth_enveloped();
    let long_auth_entry = |count: usize| {
        let longer = [&key[..], &[0x33; 80]].concat();
        let block = formatted(count as u8, &longer[..count], 96);
        pwri(Some(&kdf), &wrap, &pwri_wrap(&[0; 16], &block))
    };
    for count in [65, 92] {
        let message = with_recipients(&message, &[&long_auth_entry(count)]);
        assert_eq!(open_auth(&message, &unwrapper), Err(CMSError::PKIX(FAILED)), "{count}");
        assert_eq!(auth_stream_key_error(&message, &unwrapper), Some(CMSError::PKIX(FAILED)));
    }
    let with = |count| with_recipients(&message, &[&entry(&key, count)]);
    assert_eq!(open_auth(&with(16), &unwrapper).unwrap(), CONTENT);
    assert_eq!(auth_stream_key_error(&with(16), &unwrapper), None);
    for count in [5, 15, 17, 24, 28] {
        assert_eq!(open_auth(&with(count), &unwrapper), Err(CMSError::PKIX(FAILED)), "{count}");
        assert_eq!(auth_stream_key_error(&with(count), &unwrapper), Some(CMSError::PKIX(FAILED)));
    }

    // The AES key wrap's check is of the key and not of its length: AES-192's key wrapped
    // whole for this AES-128 content.
    let material = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let mut wrapped = [0u8; 32];
    let len = key_wrap.wrap_out(&mut DefaultRNG::default(), &[0x44; 24], &mut wrapped).unwrap();
    let entry = pwri(Some(&kdf), &seq(&[&oid(ID_AES128_WRAP)]), &wrapped[..len]);
    let message = with_recipients(&hex(KEY_WRAP_SHA1), &[&entry]);
    assert_eq!(open_with(&message, &unwrapper), Err(CMSError::PKIX(FAILED)));
    assert_eq!(stream_key_error(&message, &unwrapper), Some(CMSError::PKIX(FAILED)));
}

/// [`open`] without its own look at the version.
fn open_never_reading_version(message: &[u8]) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(message, &mut scratch)?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.password_recipients().next().unwrap()?;
    let pw = password(b"secret");
    let mut out = vec![0u8; message.len()];
    let len = enveloped.decrypt_out(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// What `openssl` with `args` and `input` came to, or `None` without it on the path.
fn openssl_output(args: &[&str], input: &[u8]) -> Option<Output> {
    let Ok(mut child) = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        eprintln!("openssl not found; skipping");
        return None;
    };
    child.stdin.take().unwrap().write_all(input).unwrap();
    Some(child.wait_with_output().unwrap())
}

/// What `openssl` with `args` and `input` writes, or `None` without it on the path.
fn openssl(args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let output = openssl_output(args, input)?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(output.stdout)
}

#[test]
fn messages_openssl_writes_open() {
    for cipher in ["-aes-128-cbc", "-aes-192-cbc", "-aes-256-cbc"] {
        let args = ["cms", "-encrypt", "-binary", "-outform", "DER", cipher, "-pwri_password"];
        let Some(message) = openssl(&[&args[..], &["pass phrase"]].concat(), CONTENT) else {
            return;
        };
        assert_eq!(open(&message, b"pass phrase").unwrap(), CONTENT, "{cipher}");
        assert_eq!(open(&message, b"pass-phrase"), Err(CMSError::PKIX(FAILED)), "{cipher}");
    }
}

/// OpenSSL's two forms of a longer message, the content in pieces under indefinite lengths
/// (`-stream`) and whole under definite ones (`-noindef`), decrypted as streams.
#[test]
fn messages_openssl_streams_decrypt_as_streams() {
    let content: Vec<u8> = (0..20_000u32).map(|i| (i * 7 + i / 255) as u8).collect();
    for (form, indefinite) in [("-stream", true), ("-noindef", false)] {
        for cipher in ["-aes-128-cbc", "-aes-256-cbc"] {
            let args = ["cms", "-encrypt", "-binary", form, "-outform", "DER", cipher];
            let password = ["-pwri_password", "pass phrase"];
            let Some(message) = openssl(&[&args[..], &password].concat(), &content) else {
                return;
            };
            assert_eq!(message[1] == 0x80, indefinite, "{form}");
            for feed in [1, 13, 4096] {
                let read = stream_open(&message, b"pass phrase", feed).unwrap();
                assert!(read == content, "{form} {cipher} {feed}");
            }
            let wrong = stream_open(&message, b"pass-phrase", 13).unwrap_err();
            assert_eq!(cms_error(wrong), Some(CMSError::PKIX(FAILED)), "{form} {cipher}");
        }
    }
}

/// What `CmsPasswordInterop.java` with `args` came to, or `None` without a class path.
fn bc_java_output(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsPasswordInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// What `CmsPasswordInterop.java` with `args` prints, from hex, or `None` without a class
/// path.
fn bc_java(args: &[&str]) -> Option<Vec<u8>> {
    let output = bc_java_output(args)?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(hex(String::from_utf8(output.stdout).unwrap().trim()))
}

#[test]
fn messages_bc_java_writes_open() {
    const AES: [&str; 3] =
        ["2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42"];
    const TDES: &str = "1.2.840.113549.3.7";
    for cipher in AES.into_iter().chain([TDES]) {
        let Some(message) = bc_java(&["enveloped", cipher, "pass phrase"]) else { return };
        assert_eq!(open(&message, b"pass phrase").unwrap(), CONTENT, "{cipher}");
        assert_eq!(open(&message, b"pass-phrase"), Err(CMSError::PKIX(FAILED)), "{cipher}");
        assert_eq!(stream_open(&message, b"pass phrase", 7).unwrap(), CONTENT, "{cipher}");

        let message = bc_java(&["auth", cipher, "pass phrase"]).unwrap();
        assert_eq!(stream_open_auth(&message, b"pass phrase", 7).unwrap(), CONTENT, "{cipher}");
        let mut scratch = [0u8; 512];
        let info = ContentInfo::from_ber(&message, &mut scratch).unwrap();
        let enveloped = info.auth_enveloped_data().unwrap();
        let recipient = enveloped.password_recipients().next().unwrap().unwrap();
        let pw = password(b"pass phrase");
        let mut out = vec![0u8; message.len()];
        let len =
            enveloped.decrypt_out(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &mut out).unwrap();
        assert_eq!(&out[..len], CONTENT, "{cipher}");
    }
}

/// Which of the two wrappers an entry was written with.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Form {
    PwriKek,
    AESWrap,
}

/// An enveloped-data over [`CONTENT`], under AES in CBC with a `CEK_LEN`-octet key, for the
/// recipient of `wrapper`: DER from one buffer, or BER written a piece at a time.
fn write_enveloped<W: PasswordKeyWrapper, const CEK_LEN: usize>(
    wrapper: &W,
    stream: bool,
) -> Vec<u8>
where
    AESAlgorithm<CEK_LEN>: AESKeyLen<CEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<CEK_LEN>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_password_recipient(wrapper, &mut rng).unwrap();
    let mut out = vec![0u8; 1024];
    if !stream {
        let len = builder.finish_out(CONTENT, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut key = None;
    let (len, mut writer, mut worker) = builder.start_stream_out(&mut key, &mut out).unwrap();
    let mut message = out[..len].to_vec();
    for part in CONTENT.chunks(7) {
        let len = writer.update_out(&mut worker, part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let finish = &mut out[..EnvelopedDataStreamWriter::FINISH_LEN];
    let len = writer.finish_out(worker, finish).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// As [`write_enveloped`], an authenticated-enveloped-data under AES in GCM.
fn write_auth_enveloped<W: PasswordKeyWrapper, const CEK_LEN: usize>(
    wrapper: &W,
    stream: bool,
) -> Vec<u8>
where
    AESAlgorithm<CEK_LEN>: AESKeyLen<CEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<CEK_LEN>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_password_recipient(wrapper, &mut rng).unwrap();
    let mut out = vec![0u8; 1024];
    if !stream {
        let len = builder.finish_out(CONTENT, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut key = None;
    let (len, mut writer, mut worker) = builder.start_stream_out(&mut key, &mut out).unwrap();
    let mut message = out[..len].to_vec();
    for part in CONTENT.chunks(7) {
        let len = writer.update_out(&mut worker, part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let finish = &mut out[..AuthEnvelopedDataStreamWriter::FINISH_LEN];
    let len = writer.finish_out(worker, finish).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// Hands `read` the version and the recipients of `message`, an enveloped-data or, with
/// `auth`, an authenticated-enveloped-data.
fn read_recipients<T>(
    message: &[u8],
    auth: bool,
    read: impl FnOnce(u8, &[RecipientInfo<'_>]) -> T,
) -> T {
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(message, &mut scratch).unwrap();
    if auth {
        let data = info.auth_enveloped_data().unwrap();
        read(data.version, &data.recipients().map(Result::unwrap).collect::<Vec<_>>())
    } else {
        let data = info.enveloped_data().unwrap();
        read(data.version, &data.recipients().map(Result::unwrap).collect::<Vec<_>>())
    }
}

/// The IV of an `id-alg-PWRI-KEK` identifier over the cipher `cbc` names.
fn pwri_kek_iv(wrap: &AlgorithmIdentifier<'_>, cbc: &OID<'_>) -> [u8; 16] {
    assert_eq!(wrap.algorithm, alg::ID_ALG_PWRI_KEK);
    // RFC 3211 Section 2.2: "The AlgorithmIdentifier parameters field for this algorithm
    // contains the KEK encryption algorithm".
    let Some(AlgorithmParameters::Unknown(cipher)) = &wrap.parameters else { panic!("a cipher") };
    let cipher: AlgorithmIdentifier<'_> = cipher.decode_as(&Config::DER).unwrap();
    assert_eq!(cipher.algorithm, *cbc);
    let Some(AlgorithmParameters::Unknown(iv)) = &cipher.parameters else { panic!("an IV") };
    let iv: OctetString<'_> = iv.decode_as(&Config::DER).unwrap();
    iv.as_bytes().try_into().expect("an IV of one block")
}

/// Holds `info` to what a wrapper of `form` writes for a `cek_len`-octet key: PBKDF2 over
/// `salt` and `iterations` with every field present and HMAC over the hash `hmac` names,
/// and the key under a `kek_len`-octet key.
fn check_entry(
    info: &RecipientInfo<'_>,
    form: Form,
    (salt, iterations, hmac): (&[u8], u32, &OID<'static>),
    kek_len: usize,
    cek_len: usize,
) {
    let RecipientInfo::Password(entry) = info else { panic!("a pwri") };
    // RFC 5652 Section 6.2.4: "It MUST always be 0."
    assert_eq!(entry.version, 0);

    let kdf = entry.key_derivation_algorithm.as_ref().expect("a key derivation");
    assert_eq!(kdf.algorithm, bouncycastle_pkix::operator::mac::ID_PBKDF2);
    let Some(AlgorithmParameters::Unknown(parameters)) = &kdf.parameters else {
        panic!("parameters")
    };
    let parameters: PBKDF2_params<'_> = parameters.decode_as(&Config::DER).unwrap();
    // NULL parameters over SHA-2 (RFC 4231 Section 3.1), none over SHA3-512 (RFC 9688
    // Section 4).
    let sha3 = *hmac == bouncycastle_pkix::operator::mac::ID_HMAC_WITH_SHA3_512;
    let prf = AlgorithmIdentifier {
        algorithm: hmac.clone(),
        parameters: (!sha3).then_some(AlgorithmParameters::Null(Null)),
    };
    let expected = PBKDF2_params {
        salt: PBKDF2Salt::Specified(OctetString::new(salt)),
        iteration_count: iterations,
        key_length: Some(kek_len as u32),
        prf: Some(prf),
    };
    assert_eq!(parameters, expected);

    let wrap = &entry.key_encryption_algorithm;
    let wrapped_len = entry.encrypted_key.as_bytes().len();
    let at = [16, 24, 32].iter().position(|len| *len == kek_len).unwrap();
    match form {
        Form::AESWrap => {
            // RFC 3565 Section 2.5: "The keyEncryptionAlgorithm parameters field MUST be
            // absent."
            let wraps = [alg::ID_AES128_WRAP, alg::ID_AES192_WRAP, alg::ID_AES256_WRAP];
            assert_eq!(*wrap, AlgorithmIdentifier::new(wraps[at].clone()));
            assert_eq!(wrapped_len, cek_len + 8);
        }
        Form::PwriKek => {
            let cbcs = [alg::ID_AES128_CBC, alg::ID_AES192_CBC, alg::ID_AES256_CBC];
            pwri_kek_iv(wrap, &cbcs[at]);
            // RFC 3211 Section 2.3.1: "a multiple of the KEK block length and at least two
            // KEK cipher blocks long", over the count, the check value and the key.
            assert_eq!(wrapped_len, (4 + cek_len).next_multiple_of(16).max(32));
        }
    }
}

/// Messages for the recipient of `wrapper`, of each kind, form and content key length,
/// are as [`check_entry`] has them and open under "a longer pass phrase" and no other password.
fn round_trips_with<W: PasswordKeyWrapper>(
    wrapper: &W,
    form: Form,
    hmac: &OID<'static>,
    kek_len: usize,
) {
    let pw = password(b"a longer pass phrase");
    let unwrapper = PBKDF2KeyUnwrapper::new(&pw);
    let wrong = password(b"pass-phrase");
    let wrong = PBKDF2KeyUnwrapper::new(&wrong);
    let derivation = (&SALT[..], MIN_ITERATIONS, hmac);
    for stream in [false, true] {
        let at = format!("{form:?} {hmac:?} {kek_len} {stream}");
        let enveloped = [
            (16, write_enveloped::<W, 16>(wrapper, stream)),
            (24, write_enveloped::<W, 24>(wrapper, stream)),
            (32, write_enveloped::<W, 32>(wrapper, stream)),
        ];
        for (cek_len, message) in enveloped {
            assert_eq!(message[1] == 0x80, stream, "{at}");
            read_recipients(&message, false, |version, recipients| {
                // RFC 5652 Section 6.1: "(any RecipientInfo structures include pwri) ...
                // THEN version is 3".
                assert_eq!(version, 3, "{at}");
                assert_eq!(recipients.len(), 1, "{at}");
                check_entry(&recipients[0], form, derivation, kek_len, cek_len);
            });
            assert_eq!(open_with(&message, &unwrapper).unwrap(), CONTENT, "{at}");
            assert_eq!(stream_open(&message, b"a longer pass phrase", 7).unwrap(), CONTENT, "{at}");
            let refused = open_with(&message, &wrong).unwrap_err();
            assert!(matches!(refused, CMSError::PKIX(PKIXError::Cipher(_))), "{at} {refused:?}");
        }
        let auth_enveloped = [
            (16, write_auth_enveloped::<W, 16>(wrapper, stream)),
            (24, write_auth_enveloped::<W, 24>(wrapper, stream)),
            (32, write_auth_enveloped::<W, 32>(wrapper, stream)),
        ];
        for (cek_len, message) in auth_enveloped {
            assert_eq!(message[1] == 0x80, stream, "{at}");
            read_recipients(&message, true, |version, recipients| {
                // RFC 5083 Section 2.1: "It MUST be set to 0."
                assert_eq!(version, 0, "{at}");
                assert_eq!(recipients.len(), 1, "{at}");
                check_entry(&recipients[0], form, derivation, kek_len, cek_len);
            });
            assert_eq!(open_auth(&message, &unwrapper).unwrap(), CONTENT, "{at}");
            assert_eq!(
                stream_open_auth(&message, b"a longer pass phrase", 7).unwrap(),
                CONTENT,
                "{at}"
            );
            let refused = open_auth(&message, &wrong).unwrap_err();
            assert!(matches!(refused, CMSError::PKIX(PKIXError::Cipher(_))), "{at} {refused:?}");
        }
    }
}

/// [`round_trips_with`] each wrapper over `H` and a `KEK_LEN`-octet key.
fn round_trips<H: MACHash, const KEK_LEN: usize>()
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let pw = password(b"a longer pass phrase");
    let (mut pwri_scratch, mut wrap_scratch) = ([0u8; 64], [0u8; 64]);
    let pwri =
        PBKDF2_PWRI_KEKKeyWrapper::<H, KEK_LEN>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();
    round_trips_with(&pwri, Form::PwriKek, &H::HMAC_ID, KEK_LEN);
    let aes_wrap =
        PBKDF2_AESKeyWrapper::<H, KEK_LEN>::new(&pw, &SALT, MIN_ITERATIONS, &mut wrap_scratch)
            .unwrap();
    round_trips_with(&aes_wrap, Form::AESWrap, &H::HMAC_ID, KEK_LEN);
}

/// Each wrapper, hash and key-encryption key length, over each kind of message, in one
/// buffer and as a stream, with a content key of each length.
#[test]
fn messages_written_here_open() {
    round_trips::<SHA224, 16>();
    round_trips::<SHA224, 24>();
    round_trips::<SHA224, 32>();
    round_trips::<SHA256, 16>();
    round_trips::<SHA256, 24>();
    round_trips::<SHA256, 32>();
    round_trips::<SHA384, 16>();
    round_trips::<SHA384, 24>();
    round_trips::<SHA384, 32>();
    round_trips::<SHA512, 16>();
    round_trips::<SHA512, 24>();
    round_trips::<SHA512, 32>();
    round_trips::<SHA3_512, 16>();
    round_trips::<SHA3_512, 24>();
    round_trips::<SHA3_512, 32>();
}

/// A content encryptor that only holds a key, of any length, and copies the content.
struct KeyOf(Vec<u8>);

impl OutputEncryptor for KeyOf {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(alg::ID_AES128_CBC)
    }

    fn key(&self) -> &[u8] {
        &self.0
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        plaintext_len
    }

    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        out[..plaintext.len()].copy_from_slice(plaintext);
        Ok(plaintext.len())
    }

    type StreamKey = AESEncryptStreamKey<16>;

    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError> {
        Err(PKIXError::AlgorithmMismatch)
    }
}

/// What adding a recipient of `wrapper` for the content key `key` comes to: the fields of
/// the entry written, as encoded identifiers and the encrypted key.
fn entry_for<W: PasswordKeyWrapper>(
    wrapper: &W,
    key: &[u8],
    rng: &mut dyn RNG,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), CMSError> {
    let encryptor = KeyOf(key.to_vec());
    let mut scratch = [0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    if let Err(refused) = builder.add_password_recipient(wrapper, rng) {
        // Nothing was added.
        let mut out = [0u8; 1024];
        let empty = builder.finish_out(CONTENT, &mut out).unwrap_err();
        assert!(matches!(&empty, CMSError::ASN1(e) if *e.kind() == ErrorKind::ConstraintViolated));
        return Err(refused);
    }
    let mut out = vec![0u8; 2048];
    let len = builder.finish_out(CONTENT, &mut out).unwrap();
    out.truncate(len);
    Ok(read_recipients(&out, false, |_, recipients| {
        let RecipientInfo::Password(entry) = &recipients[0] else { panic!("a pwri") };
        let encode = |algorithm: &AlgorithmIdentifier<'_>| {
            let mut der = [0u8; 128];
            bouncycastle_pkix::asn1::encode_to_slice(algorithm, &mut der).unwrap().to_vec()
        };
        (
            encode(entry.key_derivation_algorithm.as_ref().unwrap()),
            encode(&entry.key_encryption_algorithm),
            entry.encrypted_key.as_bytes().to_vec(),
        )
    }))
}

/// PBKDF2 under HMAC with SHA-256 of "a longer secret" over [`SALT`] with [`ITERATIONS`], 16
/// octets, as Python's `hashlib.pbkdf2_hmac` has it. The password is of 14 octets or more, which
/// a wrapper needs where `bouncycastle-digest` is built with its `fips` feature.
const KEK_SHA256: &str = "5cd4919b4010f29162f1c086319115c7";

/// RFC 3211 Section 2.3.1, checked without the unwrapper: the encrypted key is taken apart
/// under a key-encryption key computed elsewhere, and what was encrypted is the count, the
/// complement of the key's first three octets, the key and the RNG's octets as padding, to
/// whole blocks and two at least, under the IV the identifier carries, which is the RNG's
/// too.
#[test]
fn a_key_is_wrapped_as_rfc_3211_has_it() {
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&hex(KEK_SHA256), KeyType::SymmetricCipherKey);
    let kek = AES128Key::<CBC<Blocks>>::from_key_material(&material.unwrap()).unwrap();
    let drawn: Vec<u8> = (1..=251).collect();
    let mut rng = FixedSeedRNG::new(drawn.clone());
    let mut drawn = drawn.iter().copied().cycle();
    let pw = password(b"a longer secret");
    let mut scratch = [0u8; 64];
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, ITERATIONS, &mut scratch).unwrap();

    for (key_len, wrapped_len) in
        [(16, 32), (24, 32), (27, 32), (28, 32), (29, 48), (32, 48), (44, 48), (45, 64), (255, 272)]
    {
        let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 0x80) as u8).collect();
        let (kdf, wrap, mut wrapped) = entry_for(&wrapper, &key, &mut rng).unwrap();
        assert_eq!(kdf, pbkdf2(&SALT, ITERATIONS, &hex("020110300c06082a864886f70d02090500")));
        assert_eq!(wrapped.len(), wrapped_len, "{key_len}");
        // The unwrapper has the key of it.
        assert_eq!(unwrap(b"a longer secret", &kdf, &wrap, &wrapped), Ok(key.clone()), "{key_len}");
        // The padding is drawn, then the IV.
        let padding: Vec<u8> = drawn.by_ref().take(wrapped_len - 4 - key_len).collect();
        let iv: [u8; 16] = core::array::from_fn(|_| drawn.next().unwrap());
        assert_eq!(pwri_kek_iv(&identifier(&wrap), &alg::ID_AES128_CBC), iv, "{key_len}");

        // "2. Without resetting the IV (that is, using the last ciphertext block as the IV),
        // encrypt the encrypted padded key a second time": undone from the last block, whose
        // IV is the block before it, as Section 2.3.2 has it.
        let (head, last) = wrapped.split_at_mut(wrapped_len - 16);
        let before: [u8; 16] = head[head.len() - 16..].try_into().unwrap();
        kek.decrypt_inplace(&before, last).unwrap();
        let second_iv: [u8; 16] = (&*last).try_into().unwrap();
        kek.decrypt_inplace(&second_iv, head).unwrap();
        // "1. Encrypt the padded key using the KEK."
        kek.decrypt_inplace(&iv, &mut wrapped).unwrap();

        let formatted = [&[key_len as u8, !key[0], !key[1], !key[2]][..], &key, &padding].concat();
        assert_eq!(wrapped, formatted, "{key_len}");
    }
}

/// The content key `id-alg-PWRI-KEK` is written for is of 16 octets, the least the
/// unwrapper takes, to 255, the most its one-octet count holds.
#[test]
fn a_pwri_kek_key_is_held_to_its_lengths() {
    let pw = password(b"a longer secret");
    let (mut rng, mut scratch) = (DefaultRNG::default(), [0u8; 64]);
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 32>::new(&pw, &SALT, MIN_ITERATIONS, &mut scratch)
            .unwrap();
    for key_len in [0, 1, 3, 15, 256, 257, 272, 511, 512] {
        let refused = entry_for(&wrapper, &vec![0x42; key_len], &mut rng).unwrap_err();
        let length =
            SymmetricCipherError::InvalidInputLength("a PWRI-KEK key is of 16 to 255 octets");
        assert_eq!(refused, CMSError::PKIX(PKIXError::Cipher(length)), "{key_len}");
    }
    let zeros = SymmetricCipherError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);
    let refused = entry_for(&wrapper, &[0; 16], &mut rng);
    assert_eq!(refused, Err(CMSError::PKIX(PKIXError::Cipher(zeros))));
    for key_len in [16, 255] {
        let key = vec![0x42; key_len];
        let (kdf, wrap, wrapped) = entry_for(&wrapper, &key, &mut rng).unwrap();
        assert_eq!(unwrap(b"a longer secret", &kdf, &wrap, &wrapped), Ok(key), "{key_len}");
    }
}

/// The AES key wrap form is written for a key the key wrap takes, 16 octets or more in
/// whole 64-bit blocks (RFC 3394 Section 2.2.1: "n 64-bit blocks"; Section 2: "n be at
/// least two"): an AES key, or the MAC key of an authenticated-data.
#[test]
fn an_aes_key_wrap_key_is_held_to_whole_blocks() {
    let pw = password(b"a longer secret");
    let mut scratch = [0u8; 64];
    let wrapper =
        PBKDF2_AESKeyWrapper::<SHA256, 32>::new(&pw, &SALT, MIN_ITERATIONS, &mut scratch).unwrap();
    for key_len in [0, 8, 15, 17, 20, 28, 47, 63, 65] {
        let refused =
            entry_for(&wrapper, &vec![0x42; key_len], &mut DefaultRNG::default()).unwrap_err();
        let length = SymmetricCipherError::InvalidInputLength(
            "the AES key wrap of a password recipient is of two or more whole 64-bit blocks",
        );
        assert_eq!(refused, CMSError::PKIX(PKIXError::Cipher(length)), "{key_len}");
    }
    for key_len in [16, 24, 32, 40, 48, 64] {
        let key = vec![0x42; key_len];
        let (kdf, wrap, wrapped) = entry_for(&wrapper, &key, &mut DefaultRNG::default()).unwrap();
        assert_eq!(wrapped.len(), key_len + 8);
        assert_eq!(unwrap(b"a longer secret", &kdf, &wrap, &wrapped), Ok(key), "{key_len}");
    }
}

/// The same key wrapped twice by one wrapper, under the same password and salt, is two
/// different entries, each with its own IV, and each opens the message.
#[test]
fn two_wraps_of_one_key_differ_and_both_unwrap() {
    let pw = password(b"a longer pass phrase");
    let (mut rng, mut pwri_scratch) = (DefaultRNG::default(), [0u8; 64]);
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();
    let encryptor =
        AESOutputEncryptor::<16>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 2>::new_bounded(&mut scratch, encryptor);
    builder.add_password_recipient(&wrapper, &mut rng).unwrap();
    builder.add_password_recipient(&wrapper, &mut rng).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);

    read_recipients(&message, false, |_, recipients| {
        let [RecipientInfo::Password(one), RecipientInfo::Password(other)] = recipients else {
            panic!("two password recipients");
        };
        assert_eq!(one.key_derivation_algorithm, other.key_derivation_algorithm);
        let ivs = [one, other]
            .map(|entry| pwri_kek_iv(&entry.key_encryption_algorithm, &alg::ID_AES128_CBC));
        assert_ne!(ivs[0], ivs[1]);
        let (one, other) = (one.encrypted_key.as_bytes(), other.encrypted_key.as_bytes());
        // No block is shared: the padding differs as well as the IV.
        assert!(one.chunks(16).all(|block| !other.chunks(16).any(|b| b == block)));
    });
    assert_eq!(opened_by(&message, b"a longer pass phrase"), [true, true]);
}

/// Which of the password recipients of the enveloped-data `message`, in order, open it to
/// [`CONTENT`] under `pw`; the others refuse the password.
fn opened_by(message: &[u8], pw: &[u8]) -> Vec<bool> {
    let pw = password(pw);
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    enveloped
        .password_recipients()
        .map(|recipient| {
            let mut out = vec![0u8; message.len()];
            let unwrapper = PBKDF2KeyUnwrapper::new(&pw);
            match enveloped.decrypt_out(&recipient.unwrap(), &unwrapper, &mut out) {
                Ok(len) => {
                    assert_eq!(&out[..len], CONTENT);
                    true
                }
                Err(refused) => {
                    assert!(matches!(refused, CMSError::PKIX(PKIXError::Cipher(_))), "{refused:?}");
                    false
                }
            }
        })
        .collect()
}

/// A message for two password recipients, one of each form, with different passwords:
/// each password opens it as its own entry and not as the other's, and a third opens
/// neither.
#[test]
fn two_password_recipients_each_open() {
    let (first, second) = (password(b"the first pass phrase"), password(b"the second pass phrase"));
    let (mut rng, mut pwri_scratch, mut wrap_scratch) =
        (DefaultRNG::default(), [0u8; 64], [0u8; 64]);
    let pwri = PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(
        &first, &[1; 16], MIN_ITERATIONS, &mut pwri_scratch,
    )
    .unwrap();
    let aes_wrap =
        PBKDF2_AESKeyWrapper::<SHA512, 32>::new(&second, &[2; 16], 101, &mut wrap_scratch).unwrap();
    let encryptor =
        AESOutputEncryptor::<32>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 2>::new_bounded(&mut scratch, encryptor);
    builder.add_password_recipient(&pwri, &mut rng).unwrap();
    builder.add_password_recipient(&aes_wrap, &mut rng).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);

    let pwri_at = read_recipients(&message, false, |version, recipients| {
        assert_eq!(version, 3);
        assert_eq!(recipients.len(), 2);
        let pwri_at = recipients
            .iter()
            .position(|info| {
                matches!(info, RecipientInfo::Password(entry)
                    if entry.key_encryption_algorithm.algorithm == alg::ID_ALG_PWRI_KEK)
            })
            .unwrap();
        let derivation = (&[1u8; 16][..], MIN_ITERATIONS, &SHA256::HMAC_ID);
        check_entry(&recipients[pwri_at], Form::PwriKek, derivation, 16, 32);
        let derivation = (&[2u8; 16][..], 101, &SHA512::HMAC_ID);
        check_entry(&recipients[1 - pwri_at], Form::AESWrap, derivation, 32, 32);
        pwri_at
    });
    let mut by_first = [false, false];
    by_first[pwri_at] = true;
    assert_eq!(opened_by(&message, b"the first pass phrase"), by_first);
    assert_eq!(opened_by(&message, b"the second pass phrase"), by_first.map(|opened| !opened));
    assert_eq!(opened_by(&message, b"the third"), [false, false]);
}

/// A password recipient beside a key-transport recipient: each opens the message its own
/// way, and the message is version 3 for the password entry, where the key-transport
/// entry alone makes it 2 (RFC 5652 Section 6.1).
#[cfg(feature = "rsa")]
#[test]
fn a_message_for_a_password_and_a_key_transport_recipient() {
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey};
    use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};

    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let rid = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"ktri-1"));
    let pw = password(b"a longer pass phrase");

    for with_password in [true, false] {
        let mut pwri_scratch = [0u8; 64];
        let key_trans = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk);
        let pwri = PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(
            &pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch,
        )
        .unwrap();
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut scratch = [0u8; 1024];
        let mut builder = EnvelopedDataBuilder::<_, 2>::new_bounded(&mut scratch, encryptor);
        builder.add_key_trans_recipient(&rid, &key_trans, &mut rng).unwrap();
        if with_password {
            builder.add_password_recipient(&pwri, &mut rng).unwrap();
        }
        let mut message = vec![0u8; 2048];
        let len = builder.finish_out(CONTENT, &mut message).unwrap();
        message.truncate(len);

        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        assert_eq!(enveloped.version, if with_password { 3 } else { 2 });
        assert_eq!(enveloped.recipients().count(), if with_password { 2 } else { 1 });
        let by_key = enveloped.recipient_for(&rid).unwrap();
        let mut out = vec![0u8; message.len()];
        let unwrapper = RSA_OAEPKeyUnwrapper::new(&sk);
        let len = enveloped.decrypt_out(&by_key, &unwrapper, &mut out).unwrap();
        assert_eq!(&out[..len], CONTENT);
        if with_password {
            // `open` finds one password recipient and the version 3.
            assert_eq!(open(&message, b"a longer pass phrase").unwrap(), CONTENT);
        } else {
            assert_eq!(enveloped.password_recipients().count(), 0);
        }
    }
}

/// A password recipient there was no room for is not in the message, and the message is
/// not version 3 for it.
#[test]
fn a_password_recipient_that_was_not_added_does_not_set_the_version() {
    let mut rng = DefaultRNG::default();
    let material = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK), KeyType::SymmetricCipherKey);
    let key_wrap = AESKeyWrap::<16>::from_key_material(&material.unwrap()).unwrap();
    let pw = password(b"a longer pass phrase");
    let mut pwri_scratch = [0u8; 64];
    let pwri =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap, &mut rng).unwrap();
    let refused = builder.add_password_recipient(&pwri, &mut rng);
    assert!(
        matches!(&refused, Err(CMSError::ASN1(e)) if *e.kind() == ErrorKind::CapacityExceeded),
        "{refused:?}"
    );
    let mut message = vec![0u8; 2048];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.recipients().count(), 1);
    assert_eq!(enveloped.version, 2);
}

/// An RNG that draws `draws` times and then fails.
struct FailsAfter {
    draws: usize,
    rng: DefaultRNG,
}

impl FailsAfter {
    fn new(draws: usize) -> Self {
        FailsAfter { draws, rng: DefaultRNG::default() }
    }

    fn draw(&mut self) -> Result<(), RNGError> {
        self.draws = self.draws.checked_sub(1).ok_or(RNGError::GenericError("no more draws"))?;
        Ok(())
    }
}

impl RNG for FailsAfter {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.draw()?;
        self.rng.next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.draw()?;
        self.rng.next_bytes_out(out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.draw()?;
        self.rng.fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.rng.security_strength()
    }
}

/// An `id-alg-PWRI-KEK` wrap draws twice from the RNG the recipient is added with, the
/// padding and the IV, and the RNG's failure at either is the error of adding the
/// recipient, which is then not added.
#[test]
fn the_rngs_failure_is_the_wraps() {
    let pw = password(b"a longer secret");
    let failed = RNGError::GenericError("no more draws");
    let failed = CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::RNGError(failed)));
    for draws in [0, 1] {
        let (mut rng, mut scratch) = (FailsAfter::new(draws), [0u8; 64]);
        let wrapper =
            PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut scratch)
                .unwrap();
        assert_eq!(entry_for(&wrapper, &[0x42; 16], &mut rng).unwrap_err(), failed, "{draws}");
    }
    let (mut rng, mut scratch) = (FailsAfter::new(2), [0u8; 64]);
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut scratch)
            .unwrap();
    assert!(entry_for(&wrapper, &[0x42; 16], &mut rng).is_ok());
    assert_eq!(entry_for(&wrapper, &[0x42; 16], &mut rng).unwrap_err(), failed);
}

/// A wrapper is made with [`MIN_ITERATIONS`] or more, zero being fewer, and a scratch that
/// holds its PBKDF2 parameters: 24 octets and the salt, for this count and a salt this short.
#[test]
fn a_wrapper_is_held_to_its_iterations_and_its_scratch() {
    let pw = password(b"a longer secret");
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 64];
    let too_few = || Some(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"));
    for iterations in [0, 1, MIN_ITERATIONS - 1] {
        let pwri =
            PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, iterations, &mut scratch);
        assert_eq!(pwri.err(), too_few(), "{iterations}");
        let aes_wrap =
            PBKDF2_AESKeyWrapper::<SHA256, 16>::new(&pw, &SALT, iterations, &mut scratch);
        assert_eq!(aes_wrap.err(), too_few(), "{iterations}");
    }

    let needed = 24 + SALT.len();
    for (len, holds) in [(0, false), (needed - 1, false), (needed, true)] {
        let scratch = &mut scratch[..len];
        let pwri =
            PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, scratch);
        assert_eq!(pwri.is_ok(), holds, "{len}");
        assert!(holds || matches!(pwri.err(), Some(PKIXError::ASN1(_))), "{len}");
        let aes_wrap = PBKDF2_AESKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, scratch);
        assert_eq!(aes_wrap.is_ok(), holds, "{len}");
        assert!(holds || matches!(aes_wrap.err(), Some(PKIXError::ASN1(_))), "{len}");
    }

    // The salt is taken as it is: none, and a long one.
    for salt in [&[][..], &[0x5A; 64]] {
        let mut scratch = [0u8; 128];
        let wrapper =
            PBKDF2_AESKeyWrapper::<SHA256, 16>::new(&pw, salt, MIN_ITERATIONS, &mut scratch)
                .unwrap();
        let (kdf, wrap, wrapped) = entry_for(&wrapper, &[0x42; 16], &mut rng).unwrap();
        assert_eq!(kdf, pbkdf2(salt, MIN_ITERATIONS, &hex("020110300c06082a864886f70d02090500")));
        assert_eq!(unwrap(b"a longer secret", &kdf, &wrap, &wrapped), Ok(vec![0x42; 16]));
    }
}

/// A builder's scratch too small for the entry, and an output too small for the message,
/// are errors that leave nothing written.
#[test]
fn a_builder_is_held_to_its_scratch_and_its_output() {
    let pw = password(b"a longer secret");
    let (mut rng, mut pwri_scratch) = (DefaultRNG::default(), [0u8; 64]);
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &SALT, MIN_ITERATIONS, &mut pwri_scratch)
            .unwrap();
    let insufficient = |error: CMSError| matches!(&error, CMSError::ASN1(e) if matches!(e.kind(), ErrorKind::InsufficientSize { .. }));

    let encryptor =
        AESOutputEncryptor::<16>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 100];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let refused = builder.add_password_recipient(&wrapper, &mut rng).unwrap_err();
    assert!(insufficient(refused));

    let encryptor =
        AESOutputEncryptor::<16>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_password_recipient(&wrapper, &mut rng).unwrap();
    let mut out = [0xAAu8; 100];
    assert!(insufficient(builder.finish_out(CONTENT, &mut out).unwrap_err()));
    assert_eq!(out, [0u8; 100]);

    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 100];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let refused = builder.add_password_recipient(&wrapper, &mut rng).unwrap_err();
    assert!(insufficient(refused));
}

fn to_hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// An `id-alg-PWRI-KEK` message for the tools, its recipient holding "a longer pass phrase":
/// enveloped-data, or with `auth` authenticated-enveloped-data, the content under AES-128.
fn for_the_tools<H: MACHash, const KEK_LEN: usize>(auth: bool, stream: bool) -> Vec<u8>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let pw = password(b"a longer pass phrase");
    let mut scratch = [0u8; 64];
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8 ^ 0xA5);
    let wrapper =
        PBKDF2_PWRI_KEKKeyWrapper::<H, KEK_LEN>::new(&pw, &salt, ITERATIONS, &mut scratch).unwrap();
    if auth {
        write_auth_enveloped::<_, 16>(&wrapper, stream)
    } else {
        write_enveloped::<_, 16>(&wrapper, stream)
    }
}

/// [`for_the_tools`] under each length of key-encryption key and each hash.
fn messages_for_the_tools(auth: bool, stream: bool) -> [(&'static str, Vec<u8>); 4] {
    [
        ("AES-128 SHA-256", for_the_tools::<SHA256, 16>(auth, stream)),
        ("AES-192 SHA-384", for_the_tools::<SHA384, 24>(auth, stream)),
        ("AES-256 SHA-512", for_the_tools::<SHA512, 32>(auth, stream)),
        ("AES-256 SHA-224", for_the_tools::<SHA224, 32>(auth, stream)),
    ]
}

const OPENSSL_DECRYPT: [&str; 6] =
    ["cms", "-decrypt", "-inform", "DER", "-pwri_password", "a longer pass phrase"];

/// OpenSSL opens what is written here under `id-alg-PWRI-KEK`, with the PBKDF2 `prf` named
/// and the `keyLength` present: enveloped-data and authenticated-enveloped-data, from one
/// buffer and as a stream.
#[test]
fn openssl_opens_messages_written_here() {
    for (auth, stream) in [(false, false), (false, true), (true, false), (true, true)] {
        for (named, message) in messages_for_the_tools(auth, stream) {
            let Some(content) = openssl(&OPENSSL_DECRYPT, &message) else { return };
            assert_eq!(content, CONTENT, "{named} {auth} {stream}");
        }
    }
}

/// bc-java opens the same.
#[test]
fn bc_java_opens_messages_written_here() {
    for (auth, stream) in [(false, false), (false, true), (true, false), (true, true)] {
        let mode = if auth { "open-auth" } else { "open" };
        for (named, message) in messages_for_the_tools(auth, stream) {
            let Some(content) = bc_java(&[mode, &to_hex(&message), "a longer pass phrase"]) else {
                return;
            };
            assert_eq!(content, CONTENT, "{named} {auth} {stream}");
        }
    }
}

/// Neither tool reads a password recipient's key under the AES key wrap (RFC 3565 Section
/// 2.5), which is why `id-alg-PWRI-KEK` is the form to send them: OpenSSL 3.0.13 reports
/// an unsupported key encryption algorithm, and bc-java 1.88 fails on the identifier's
/// absent parameters.
#[test]
fn neither_tool_opens_the_aes_key_wrap_form() {
    let pw = password(b"a longer pass phrase");
    let mut scratch = [0u8; 64];
    let wrapper =
        PBKDF2_AESKeyWrapper::<SHA256, 16>::new(&pw, &SALT, ITERATIONS, &mut scratch).unwrap();
    let message = write_enveloped::<_, 16>(&wrapper, false);
    assert_eq!(open(&message, b"a longer pass phrase").unwrap(), CONTENT);

    if let Some(output) = openssl_output(&OPENSSL_DECRYPT, &message) {
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("unsupported key encryption algorithm"), "{said}");
    }
    if let Some(output) = bc_java_output(&["open", &to_hex(&message), "a longer pass phrase"]) {
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("PasswordRecipientInformation"), "{said}");
    }
}
