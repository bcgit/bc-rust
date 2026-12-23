//! Which bytes of a hand-built ELF image the binary HMAC covers, and what the walk compares:
//! `for_each_hashed_range` over a whole file and `FileWalk` over its pieces, recorded as file
//! ranges and bytes, so that no hashing is needed. The HMAC over them is `bouncycastle-digest`'s
//! `integrity_image_hmac_tests`.

mod elf_image;

use bouncycastle_fips_image::{
    FileWalk, ImageError, SLOT_LEN, SLOT_MAGIC_LEN, Segment, file_bytes, find_slot,
    for_each_hashed_range, read_only_segments,
};
use elf_image::*;

/// The file ranges `for_each_hashed_range` feeds, in order, for the slot at `slot_offset`.
fn hashed(image: &[u8], slot_offset: u64) -> Result<Vec<(usize, usize)>, ImageError> {
    let base = image.as_ptr() as usize;
    let mut ranges = Vec::new();
    for_each_hashed_range(image, slot_offset, |b| {
        assert!(!b.is_empty(), "an empty range is not fed");
        let start = b.as_ptr() as usize - base;
        ranges.push((start, start + b.len()));
    })?;
    Ok(ranges)
}

/// The usual image, 0x600 bytes, with a slot at `slot`.
fn usual(slot: usize) -> Vec<u8> {
    let mut image = image(true, false, &usual_phdrs(), USUAL_LEN);
    put_magic(&mut image, slot);
    image
}

/// The bytes a walk of `file` in pieces of `len` hands on, against `mapped` as the segments in
/// memory.
fn walked(file: &[u8], mapped: &[u8], slot: u64, len: usize) -> Result<Vec<u8>, ImageError> {
    let segments = read_only_segments(file)?;
    let mut walk = FileWalk::new(&segments, slot)?;
    let mut fed = Vec::new();
    for piece in file.chunks(len) {
        walk.feed(
            piece,
            |s| file_bytes(mapped, s),
            |b| {
                assert!(!b.is_empty(), "an empty range is not fed");
                fed.extend_from_slice(b);
            },
        )?;
    }
    walk.finish()?;
    Ok(fed)
}

#[test]
fn the_whole_file_without_the_slots_value() {
    let image = usual(0x420);
    assert_eq!(find_slot(&image), Ok(0x420));

    // Everything up to the end of the slot's magic and everything after the slot: the header
    // segment, the gaps between segments, rodata, text, the writable segment at 0x500..0x580
    // and the bytes after the last segment.
    assert_eq!(hashed(&image, 0x420).unwrap(), [(0, 0x430), (0x470, 0x600)]);

    // The slot at the start, and at the end, of a segment.
    assert_eq!(hashed(&image, 0x400).unwrap(), [(0, 0x410), (0x450, 0x600)]);
    let at_end = 0x500 - SLOT_LEN as u64;
    assert_eq!(hashed(&image, at_end).unwrap(), [(0, 0x4c0), (0x500, 0x600)]);
    // At the start of the file's first segment only its magic is before the value. (No real
    // slot can be there, over the ELF header; the walk does not care what the slot's bytes are.)
    assert_eq!(hashed(&image, 0).unwrap(), [(0, 0x10), (0x50, 0x600)]);

    // A file that ends with its last read-only segment, which ends with the slot.
    let short = &image[..0x500];
    assert_eq!(hashed(short, at_end).unwrap(), [(0, 0x4c0)]);
}

#[test]
fn the_slot_must_lie_wholly_inside_a_read_only_segment() {
    let image = usual(0x420);
    // Across the end of text, across its start, in the writable segment, after every segment,
    // past the end of the file, and where its end overflows.
    for outside in [0x4b1, 0x3f0, 0x510, 0x5a0, 0x2000, u64::MAX - 10, u64::MAX] {
        let mut fed = false;
        assert_eq!(
            for_each_hashed_range(&image, outside, |_| fed = true),
            Err(ImageError::SlotOutsideSegments),
            "{outside:#x}"
        );
        assert!(!fed, "{outside:#x}");
        let segments = read_only_segments(&image).unwrap();
        assert_eq!(
            FileWalk::new(&segments, outside).err(),
            Some(ImageError::SlotOutsideSegments),
            "{outside:#x}"
        );
    }
}

#[test]
fn a_file_that_is_no_elf_file_or_ends_inside_a_read_only_segment_is_refused() {
    let image = usual(0x420);
    assert_eq!(hashed(b"not an ELF file", 0), Err(ImageError::NotElf));
    // The last read-only segment ends at 0x500.
    assert_eq!(hashed(&image[..0x4ff], 0x420), Err(ImageError::Truncated));
    assert_eq!(hashed(&image[..0x500], 0x420).map(|r| r.len()), Ok(2));
    // The writable segment's bytes need not be there for the walk; they are hashed if they are.
    assert_eq!(hashed(&image[..0x540], 0x420).unwrap(), [(0, 0x430), (0x470, 0x540)]);
    // An empty read-only segment past the end of the file is still a segment the file lacks.
    let mut phdrs = usual_phdrs();
    phdrs.push(load(PF_R, 0x601, 0x3000, 0));
    let image = elf_image::image(true, false, &phdrs, USUAL_LEN);
    assert_eq!(hashed(&image, 0x420), Err(ImageError::Truncated));
    phdrs.pop();
    phdrs.push(load(PF_R, 0x600, 0x3000, 0));
    let image = elf_image::image(true, false, &phdrs, USUAL_LEN);
    assert_eq!(hashed(&image, 0x420).map(|r| r.len()), Ok(2));
}

#[test]
fn a_walk_in_pieces_hands_on_the_same_bytes_as_the_whole_file() {
    let image = usual(0x420);
    let expected = [&image[..0x430], &image[0x470..]].concat();
    // Pieces that end before, inside and after the slot, on the end of its magic (0x430) and on
    // every segment boundary; one byte at
    // a time; and the file in one piece.
    for len in [1, 7, 0x10, 0x50, 0x100, 0x123, 0x421, 0x430, 0x46f, 0x5ff, 0x600, 0x1000] {
        assert_eq!(walked(&image, &image, 0x420, len).unwrap(), expected, "{len:#x}");
    }
    // The same with the slot at a segment's edges, where a piece can end exactly on it.
    for slot in [0x400, 0x4b0] {
        let image = usual(slot);
        let expected = [&image[..slot + SLOT_MAGIC_LEN], &image[slot + SLOT_LEN..]].concat();
        for len in [1, 0x50, 0x100, 0x400, 0x450] {
            assert_eq!(walked(&image, &image, slot as u64, len).unwrap(), expected, "{len:#x}");
        }
    }
    // An empty piece changes nothing.
    let segments = read_only_segments(&image).unwrap();
    let mut walk = FileWalk::new(&segments, 0x420).unwrap();
    walk.feed(&[], |_| panic!("no segment is in an empty piece"), |_| panic!("nothing to feed"))
        .unwrap();
    walk.feed(&image, |s| file_bytes(&image, s), |_| {}).unwrap();
    walk.finish().unwrap();
}

#[test]
fn a_walk_that_stops_before_the_end_of_a_read_only_segment_does_not_finish() {
    let image = usual(0x420);
    let segments = read_only_segments(&image).unwrap();
    for (len, finishes) in [(0, false), (0x200, false), (0x4ff, false), (0x500, true)] {
        let mut walk = FileWalk::new(&segments, 0x420).unwrap();
        walk.feed(&image[..len], |s| file_bytes(&image, s), |_| {}).unwrap();
        assert_eq!(walk.finish().is_ok(), finishes, "{len:#x}");
    }
}

#[test]
fn every_byte_of_a_read_only_segment_is_compared_with_memory_and_no_other() {
    let image = usual(0x420);
    let read_only = |at: usize| {
        (0..0x200).contains(&at) || (0x300..0x380).contains(&at) || (0x400..0x500).contains(&at)
    };
    for at in 0..image.len() {
        // The segments in memory differ from the file in one byte. The headers stay the
        // file's: they say where the segments are.
        let mut mapped = image.clone();
        mapped[at] ^= 1;
        for len in [0x40, 0x600] {
            let result = walked(&image, &mapped, 0x420, len);
            if read_only(at) {
                // The slot's own bytes too: memory must hold the value the file holds.
                assert_eq!(result, Err(ImageError::MappedSegmentDiffers), "{at:#x} {len:#x}");
            } else {
                assert!(result.is_ok(), "{at:#x} {len:#x}");
            }
        }
    }
}

#[test]
fn nothing_of_a_piece_is_handed_on_if_a_segment_in_it_differs() {
    let image = usual(0x420);
    let mut mapped = image.clone();
    mapped[0x4ff] ^= 1;
    let segments = read_only_segments(&image).unwrap();
    let mut walk = FileWalk::new(&segments, 0x420).unwrap();
    let mut fed = 0;
    walk.feed(&image[..0x400], |s| file_bytes(&mapped, s), |b| fed += b.len()).unwrap();
    assert_eq!(fed, 0x400);
    assert_eq!(
        walk.feed(&image[0x400..], |s| file_bytes(&mapped, s), |b| fed += b.len()),
        Err(ImageError::MappedSegmentDiffers)
    );
    assert_eq!(fed, 0x400);
}

/// A walk of the whole of `image` in one piece, against `mapped`.
fn walk_with<'m>(
    image: &[u8],
    slot: u64,
    mapped: impl FnMut(&Segment) -> Option<&'m [u8]>,
) -> Result<(), ImageError> {
    let segments = read_only_segments(image).unwrap();
    let mut walk = FileWalk::new(&segments, slot).unwrap();
    walk.feed(image, mapped, |_| {})
}

#[test]
fn memory_without_a_segment_or_with_one_of_the_wrong_length_is_refused() {
    let image = usual(0x420);
    assert_eq!(walk_with(&image, 0x420, |s| file_bytes(&image, s)), Ok(()));
    assert_eq!(walk_with(&image, 0x420, |_| None), Err(ImageError::Truncated));
    assert_eq!(
        walk_with(&image, 0x420, |s| file_bytes(&image, s).map(|b| &b[1..])),
        Err(ImageError::Truncated)
    );
    assert_eq!(
        walk_with(&image, 0x420, |s| {
            image.get(s.offset as usize..(s.offset + s.filesz) as usize + 1)
        }),
        Err(ImageError::Truncated)
    );
    // A segment is asked for only when a piece holds some of it.
    let segments = read_only_segments(&image).unwrap();
    let mut walk = FileWalk::new(&segments, 0x420).unwrap();
    walk.feed(&image[..0x200], |s| (s.offset == 0).then(|| &image[..0x200]), |_| {}).unwrap();
    // 0x200..0x300 is in no segment.
    walk.feed(&image[0x200..0x300], |_| panic!("no segment here"), |_| {}).unwrap();
}

#[test]
fn overlapping_segments_are_each_compared_and_the_file_is_hashed_once() {
    let phdrs = [load(PF_R, 0, 0, 0x200), load(PF_R | PF_X, 0x100, 0x1100, 0x200)];
    let mut image = image(true, false, &phdrs, 0x300);
    put_magic(&mut image, 0x1c0);
    assert_eq!(hashed(&image, 0x1c0).unwrap(), [(0, 0x1d0), (0x210, 0x300)]);
    // 0x180 is in both: a difference in either segment's memory is found.
    let mut other = image.clone();
    other[0x180] ^= 1;
    for differing in [0, 0x100] {
        let mapped =
            |s: &Segment| file_bytes(if s.offset == differing { &other } else { &image }, s);
        assert_eq!(walk_with(&image, 0x1c0, mapped), Err(ImageError::MappedSegmentDiffers));
    }
}

#[test]
fn file_bytes_is_the_segments_range_if_it_is_inside_the_file() {
    let image: Vec<u8> = (0..0x100u32).map(|i| i as u8).collect();
    let seg = |offset, filesz| Segment { offset, vaddr: 0, filesz };
    assert_eq!(file_bytes(&image, &seg(0x10, 0x20)), Some(&image[0x10..0x30]));
    assert_eq!(file_bytes(&image, &seg(0xf0, 0x10)), Some(&image[0xf0..]));
    assert_eq!(file_bytes(&image, &seg(0xf0, 0x11)), None);
    assert_eq!(file_bytes(&image, &seg(0x100, 0)), Some(&image[0x100..]));
    assert_eq!(file_bytes(&image, &seg(0x101, 0)), None);
    assert_eq!(file_bytes(&image, &seg(u64::MAX, 2)), None);
}
