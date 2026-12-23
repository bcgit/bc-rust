//! `integrity::image_hmac` over hand-built ELF images: HMAC-SHA-512 under the public key of the
//! whole file without the value in its slot, which it finds by its magic; and every other byte
//! of the file changes it, whichever segment it is in or none. Which bytes the walk hands on is
//! `bouncycastle-fips-image`'s `hashed_ranges_tests`; this checks the HMAC over them. Not under
//! `--cfg bouncycastle_fips_integrity`, where the HMAC is refused in this uninstalled test binary.

#![cfg(all(feature = "fips", not(bouncycastle_fips_integrity)))]

#[path = "../../fips-image/tests/elf_image/mod.rs"]
mod elf_image;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::integrity::image_hmac;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_fips_image::{ImageError, KEY};
use elf_image::*;

/// HMAC-SHA-512 under KEY of the concatenation of `ranges` of `image`, computed independently of
/// the walk.
fn expected(image: &[u8], ranges: &[(usize, usize)]) -> [u8; 64] {
    let material = KeyMaterial::<64>::from_bytes_as_type(KEY, KeyType::MACKey).unwrap();
    let key = HMACKey::<SHA512>::from_key_material_allow_weak(&material).unwrap();
    let mut generator = key.create_generator();
    for &(start, end) in ranges {
        generator.do_update(&image[start..end]);
    }
    generator.do_final()
}

#[test]
fn covers_the_whole_file_without_the_slots_value() {
    let mut image = image(true, false, &usual_phdrs(), USUAL_LEN);
    put_magic(&mut image, 0x420);

    // Everything up to the end of the magic of the slot (0x420..0x470), then everything after
    // the slot.
    let ranges = [(0, 0x430), (0x470, USUAL_LEN)];
    let value = image_hmac(&image).unwrap();
    assert_eq!(value, expected(&image, &ranges));

    // Every byte outside the slot's value (0x430..0x470) changes the value: the headers, the
    // read-only segments, the gaps between segments, the writable segment (0x500..0x580) and the bytes after the last
    // segment. The value's own bytes do not.
    for at in 0..image.len() {
        let mut changed = image.clone();
        changed[at] ^= 1;
        match image_hmac(&changed) {
            Ok(v) => assert_eq!(v == value, (0x430..0x470).contains(&at), "byte {at:#x}"),
            // A changed magic leaves no slot.
            Err(ImageError::NoSlot) => assert!((0x420..0x430).contains(&at), "byte {at:#x}"),
            // A changed ELF or program header can make the file unparseable, or move the slot
            // out of its segment; that is a change too.
            Err(_) => assert!(at < 0x40 + 6 * 56, "byte {at:#x}"),
        }
    }

    // So does a byte added or removed at the end, where no segment is.
    assert_ne!(image_hmac(&image[..USUAL_LEN - 1]).unwrap(), value);
    image.push(0);
    assert_ne!(image_hmac(&image).unwrap(), value);
}

#[test]
fn an_image_without_one_slot_inside_its_read_only_segments_has_no_value() {
    let mut image = image(true, false, &usual_phdrs(), USUAL_LEN);
    assert_eq!(image_hmac(&image), Err(ImageError::NoSlot));
    put_magic(&mut image, 0x420);
    put_magic(&mut image, 0x350);
    assert_eq!(image_hmac(&image), Err(ImageError::MultipleSlots));
    image[0x420] ^= 1;
    // At 0x350 the slot runs past rodata's end, 0x380.
    assert_eq!(image_hmac(&image), Err(ImageError::SlotOutsideSegments));
    // In the writable segment the program could not hold the file to it.
    image[0x350] ^= 1;
    put_magic(&mut image, 0x510);
    assert_eq!(image_hmac(&image), Err(ImageError::SlotOutsideSegments));
    // In no segment at all, as a copy of the magic in debug information would be.
    image[0x510] ^= 1;
    put_magic(&mut image, 0x5a0);
    assert_eq!(image_hmac(&image), Err(ImageError::SlotOutsideSegments));

    let mut image = elf_image::image(true, false, &usual_phdrs(), USUAL_LEN);
    put_magic(&mut image, 0x420);
    assert_eq!(image_hmac(&image[..0x4ff]), Err(ImageError::Truncated));
    let mut not_elf = b"not elf, but ".to_vec();
    not_elf.extend_from_slice(&bouncycastle_fips_image::SLOT_MAGIC);
    assert_eq!(image_hmac(&not_elf), Err(ImageError::NotElf));
}

/// Without the `cfg` the test is not compiled, and neither is its marker: a post-link tool finds
/// none in this program, which has the `fips` feature and `image_hmac`.
#[cfg(target_os = "linux")]
#[test]
fn a_program_without_the_test_has_no_test_marker() {
    let file = std::fs::read("/proc/self/exe").unwrap();
    assert_eq!(bouncycastle_fips_image::find_test_marker(&file), Err(ImageError::NoTestMarker));
}
