//! What making a cipher key leaves on the dead stack: `from_key_material`,
//! `from_key_material_allow_weak` and `generate` of a block cipher key
//! (bouncycastle_symmetric::BlockCipherKey) over every cipher and key length under a mode of each
//! kind of key state, of a Triple-DES key, an XTS key and the Ascon-AEAD128 key, and each key's
//! copy. Every one returns to a [`Slot`], and its rows fail the check: a construction runs in a
//! wiped frame, a copy stages nothing, and every byte of the key returned is one the operation
//! wrote ([`Scan::written`]).
//!
//! The kinds of key state: the keyed permutation alone (`CTR`, and `CCM` and `KW` as the modes
//! other rows use), the permutation with H (`GCM`), with CMAC's subkeys (`CMAC`), with its
//! decryption schedule alone (`KW_INV`) and with the key's strength (`GCM_SIV`); `CMAC` and
//! `GMAC` take a MAC key, which is copied and retyped for the permutation on the way.
//!
//! Searched for: the key's bytes, and the words of the key object returned, which are the
//! schedule and whatever the mode keeps beside it. The comparison of two runs reaches the rest.
//!
//! Triple-DES is here twice: as its own key type, and as a `BlockCipherKey` over its engine
//! under `CMAC`, the deepest construction of those that share the block cipher keys' wipe.

use super::*;
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle_symmetric::aes::{XTS_AES_128_Key, XTS_AES_256_Key};
use bouncycastle_symmetric::aria::{ARIA128Key, ARIA192Key, ARIA256Key};
use bouncycastle_symmetric::ascon::AsconAEAD128Key;
use bouncycastle_symmetric::camellia::{Camellia128Key, Camellia192Key, Camellia256Key};
use bouncycastle_symmetric::modes::{CCM, CFB, CMAC, CTR, GCM, GCM_SIV, GMAC, KW, KW_INV, TKW};
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_symmetric::tdes::hazmat::TDESInternal;
use bouncycastle_symmetric::tdes::{TDES2Key, TDES3Key};

/// The rows of one cipher at one key length under each kind of mode it has here.
macro_rules! block_cipher {
    ($scan:ident, $key:ident, $kl:literal, $name:literal, [$($mode:ty => $mode_name:literal),*]) => {
        key::<$key<CTR>, $kl>($scan, concat!($name, "-CTR"), KeyType::SymmetricCipherKey);
        key::<$key<GCM>, $kl>($scan, concat!($name, "-GCM"), KeyType::SymmetricCipherKey);
        key::<$key<CMAC>, $kl>($scan, concat!($name, "-CMAC"), KeyType::MACKey);
        key::<$key<KW_INV>, $kl>($scan, concat!($name, "-KW_INV"), KeyType::SymmetricCipherKey);
        key::<$key<GMAC>, $kl>($scan, concat!($name, "-GMAC"), KeyType::MACKey);
        key::<$key<CCM>, $kl>($scan, concat!($name, "-CCM"), KeyType::SymmetricCipherKey);
        $(key::<$key<$mode>, $kl>($scan, concat!($name, "-", $mode_name), <$mode as KeyTyped>::KEY_TYPE);)*
    };
}

/// The key type each of the modes named beside a cipher asks for.
trait KeyTyped {
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;
}
impl KeyTyped for KW {}
impl KeyTyped for GCM_SIV {}

pub(crate) fn run(scan: &mut Scan) {
    block_cipher!(scan, AES128Key, 16, "AES-128", [KW => "KW", GCM_SIV => "GCM-SIV"]);
    block_cipher!(scan, AES192Key, 24, "AES-192", []);
    block_cipher!(scan, AES256Key, 32, "AES-256", [GCM_SIV => "GCM-SIV"]);
    block_cipher!(scan, SM4Key, 16, "SM4", [KW => "KW"]);
    block_cipher!(scan, ARIA128Key, 16, "ARIA-128", []);
    block_cipher!(scan, ARIA192Key, 24, "ARIA-192", []);
    block_cipher!(scan, ARIA256Key, 32, "ARIA-256", []);
    block_cipher!(scan, Camellia128Key, 16, "Camellia-128", []);
    block_cipher!(scan, Camellia192Key, 24, "Camellia-192", []);
    block_cipher!(scan, Camellia256Key, 32, "Camellia-256", []);

    key::<BlockCipherKey<TDESInternal, CMAC<8>>, 24>(scan, "TDES-CMAC", KeyType::MACKey);
    key::<TDES3Key<CFB>, 24>(scan, "TDES-CFB", KeyType::SymmetricCipherKey);
    key::<TDES3Key<TKW>, 24>(scan, "TDES-TKW", KeyType::SymmetricCipherKey);
    key::<TDES2Key<CFB>, 16>(scan, "TDES2-CFB", KeyType::SymmetricCipherKey);

    // An XTS key has no copy.
    made::<XTS_AES_128_Key, 32>(scan, "XTS-AES-128", KeyType::SymmetricCipherKey, None);
    made::<XTS_AES_256_Key, 64>(scan, "XTS-AES-256", KeyType::SymmetricCipherKey, None);

    key::<AsconAEAD128Key, 16>(scan, "Ascon-AEAD128", KeyType::SymmetricCipherKey);
}

/// Every way of making a `K`, and its copy.
fn key<K: FromKeyMaterial<KL> + Clone, const KL: usize>(
    scan: &mut Scan,
    name: &str,
    key_type: KeyType,
) {
    made::<K, KL>(scan, name, key_type, Some(K::clone));
}

/// Every way of making a `K`, and its copy by `clone` if it has one.
fn made<K: FromKeyMaterial<KL>, const KL: usize>(
    scan: &mut Scan,
    name: &str,
    key_type: KeyType,
    clone: Option<fn(&K) -> K>,
) {
    let op = |what: &str| format!("{name} key {what}");
    // A Camellia key's state is of alignment 8, and the key ends in four bytes of padding.
    let padding = if name.starts_with("Camellia") { 4 } else { 0 };
    // A copy's padding is its source's, the same in both of `written`'s runs, so the row of a
    // copy shows none: what holds a key type's pad is the rows of its construction.
    let mut material = Box::new(KeyMaterial::<KL>::new());
    let mut rng = Box::new(FixedSeedRNG::new([0u8; KL]));
    let mut made = Slot::<Result<K, SymmetricCipherError>>::new();
    let mut copy = Slot::<K>::new();
    let mut whole = Slot::<K>::new();

    for i in 0..2 {
        let raw: [u8; KL] = bytes_of(&format!("{name} key {i}"), KL).try_into().unwrap();
        *material = KeyMaterial::from_bytes_as_type(&raw, key_type).unwrap();
        let mut made_by = |scan: &mut Scan, what: &str, f: &mut dyn FnMut() -> _| {
            scan.run_into(&mut made, &mut *f);
            assert!(made.get().is_ok());
            let image = made.image();
            let values = vec![named("key", &raw), named("key object", &secret_words(&image))];
            scan.clean(&op(what), &values);
            scan.pair(i, &op(what), &[]);
            let what = op(&format!("{what}, the key returned"));
            scan.written(&what, &mut whole, padding, &mut || f().unwrap());
        };

        made_by(scan, "from_key_material_allow_weak", &mut || {
            K::from_key_material_allow_weak(&material)
        });
        // The fixed RNG hands back its seed, so the key drawn is the same bytes.
        made_by(scan, "generate", &mut || {
            *rng = FixedSeedRNG::new(raw);
            K::generate(&mut *rng)
        });
        made_by(scan, "from_key_material", &mut || K::from_key_material(&material));

        // A key refused for its strength, as one is by a self-test gate: no key is returned,
        // and the wipe is the same. Two-key Triple-DES asks no strength.
        material.set_security_strength(SecurityStrength::None).unwrap();
        scan.run_into(&mut made, || K::from_key_material(&material));
        if made.get().is_err() {
            scan.clean(&op("from_key_material, refused"), &vec![named("key", &raw)]);
            scan.pair(i, &op("from_key_material, refused"), &[]);
        }
        scan.run_into(&mut made, || K::from_key_material_allow_weak(&material));
        assert!(made.get().is_ok());

        let Some(clone) = clone else { continue };
        let source = made.get().as_ref().unwrap();
        scan.run_into(&mut copy, || clone(source));
        let image = copy.image();
        let values = vec![named("key", &raw), named("key object", &secret_words(&image))];
        scan.clean(&op("clone"), &values);
        scan.pair(i, &op("clone"), &[]);
        let what = op("clone, the key returned");
        scan.written(&what, &mut whole, padding, &mut || clone(source));
    }
}

/// The 8-byte words of a key object's image that are of its schedule or of what its mode keeps:
/// those with four bytes or more that are not zero. The others are the strength, the padding
/// and a `Result`'s discriminant, small numbers that a stack holds anyway.
fn secret_words(image: &[u8]) -> Vec<u8> {
    image
        .chunks_exact(8)
        .filter(|word| word.iter().filter(|b| **b != 0).count() >= 4)
        .flatten()
        .copied()
        .collect()
}

/// Paints the stack from here down with `fill`.
#[inline(never)]
fn paint_with(fill: u8) {
    let mut frame = [fill; DEPTH + PAD];
    black_box(&mut frame);
}

impl Scan {
    /// Whether every byte of what `f` returns to `slot` is one `f` wrote: it is run twice over
    /// the same inputs, the slot and the stack painted with one byte and then with another,
    /// and a byte of the two images that differs is one no field covers, padding, which holds
    /// the slot's paint or what a frame the value was copied through held. A key type here has
    /// `padding` bytes of it at its end, none but for Camellia's (its `NO_PADDING` assertion);
    /// those are reported, and a byte anywhere else fails the check. Not seen: padding that
    /// holds the same in both runs, as a copy's does, which is its source's.
    fn written<T>(
        &mut self,
        operation: &str,
        slot: &mut Slot<T>,
        padding: usize,
        f: &mut dyn FnMut() -> T,
    ) {
        let mut images = [0x5a, 0xc3].map(|fill| {
            slot.clear();
            let to = slot.value.as_mut_ptr();
            // SAFETY: within the slot's block, which holds no value.
            unsafe { to.cast::<u8>().write_bytes(fill, size_of::<T>()) };
            paint_with(fill);
            // SAFETY: `to` is the slot's block, which holds no value.
            unsafe { to.write(run_deep(&mut *f)) };
            slot.full = true;
            slot.image()
        });
        let [first, second] = &mut images;
        let differs = |from: usize, to: usize| {
            (from..to).filter(|i| first[*i] != second[*i]).count()
        };
        let end = first.len() - padding;
        match (differs(0, end), differs(end, first.len())) {
            (0, 0) => println!("ok   {operation}: every byte of it was written"),
            (0, count) => {
                println!("left {operation}: {count} of its last {padding} bytes are padding")
            }
            (count, _) => {
                println!(
                    "FAIL {operation}: {count} of its {} bytes were written by nothing",
                    first.len()
                );
                self.failures += 1;
            }
        }
        first.fill(0);
        second.fill(0);
    }
}
