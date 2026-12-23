//! The ELF program-header walk and the slot search, against hand-built images.

mod elf_image;

use bouncycastle_fips_image::{
    ImageError, MAX_SEGMENTS, SLOT_MAGIC, Segment, TEST_MARKER, find_slot, find_test_marker,
    read_only_segments,
};
use elf_image::*;

fn seg(offset: u64, vaddr: u64, filesz: u64) -> Segment {
    Segment { offset, vaddr, filesz }
}

#[test]
fn the_read_only_loads_in_file_order_for_every_class_and_byte_order() {
    for (elf64, big_endian) in [(true, false), (true, true), (false, false), (false, true)] {
        let image = image(elf64, big_endian, &usual_phdrs(), USUAL_LEN);
        let segments = read_only_segments(&image).unwrap();
        // No PT_PHDR, no PT_GNU_STACK, no RW; the rodata listed last comes second.
        assert_eq!(
            segments.as_slice(),
            [seg(0, 0, 0x200), seg(0x300, 0x300, 0x80), seg(0x400, 0x1400, 0x100)],
            "elf64 {elf64}, big-endian {big_endian}"
        );
        assert_eq!(segments.header_vaddr(), Some(0));
        // Only the headers are needed: the image cut after the table parses the same.
        assert_eq!(read_only_segments(&image[..64 + 6 * 56]).unwrap(), segments);
    }
}

#[test]
fn equal_offsets_keep_the_table_order() {
    let phdrs =
        [load(PF_R, 0x300, 0x5300, 0x10), load(PF_R, 0x300, 0x6300, 0x20), load(PF_R, 0, 0x100, 8)];
    let segments = read_only_segments(&image(true, false, &phdrs, 0x400)).unwrap();
    assert_eq!(
        segments.as_slice(),
        [seg(0, 0x100, 8), seg(0x300, 0x5300, 0x10), seg(0x300, 0x6300, 0x20)]
    );
}

#[test]
fn the_header_vaddr_is_the_first_load_at_offset_zero() {
    let phdrs = [
        load(PF_R, 0x100, 0x6100, 0x10),
        load(PF_R, 0, 0x7000, 0x100),
        load(PF_R, 0, 0x8000, 0x100),
    ];
    let segments = read_only_segments(&image(true, false, &phdrs, 0x200)).unwrap();
    assert_eq!(segments.header_vaddr(), Some(0x7000));
    // It is the first of the list, as `Segments::header_vaddr` says.
    assert_eq!(segments.as_slice()[0], seg(0, 0x7000, 0x100));

    // A non-load at offset 0 does not count.
    let phdrs = [
        Phdr { p_type: PT_GNU_STACK, flags: PF_R | PF_W, offset: 0, vaddr: 0x9000, filesz: 0 },
        load(PF_R, 0x100, 0x100, 0x10),
    ];
    assert_eq!(
        read_only_segments(&image(true, false, &phdrs, 0x200)).unwrap().header_vaddr(),
        None
    );
}

/// The segment that holds the ELF header must not be writable: what `-Wl,--omagic` links, one
/// `RWE` segment from file offset 0, is refused, in every class and byte order.
#[test]
fn a_writable_header_segment_is_refused() {
    for (elf64, big_endian) in [(true, false), (true, true), (false, false), (false, true)] {
        let refused = |phdrs: &[Phdr]| {
            assert_eq!(
                read_only_segments(&image(elf64, big_endian, phdrs, 0x400)),
                Err(ImageError::WritableHeaderSegment),
                "elf64 {elf64}, big-endian {big_endian}"
            );
        };
        refused(&[load(PF_R | PF_W | PF_X, 0, 0x40_0000, 0x400)]);
        refused(&[load(PF_R | PF_W, 0, 0x7000, 0x100)]);
        refused(&[load(PF_W, 0, 0x7000, 0x100)]);
        // Wherever it is in the table, and whatever follows it: a later read-only load at offset
        // 0 does not stand in for it.
        refused(&[
            load(PF_R | PF_X, 0x200, 0x1200, 0x100),
            load(PF_R | PF_W, 0, 0x7000, 0x100),
            load(PF_R, 0, 0x8000, 0x100),
        ]);

        // Only the header's segment: the same flags at any other offset are an ordinary writable
        // segment, left out; so is a writable load at offset 0 that is not the first there.
        let ok =
            |phdrs: &[Phdr]| read_only_segments(&image(elf64, big_endian, phdrs, 0x400)).unwrap();
        let data_elsewhere = ok(&[load(PF_R, 0, 0, 0x200), load(PF_R | PF_W, 1, 0x2001, 0x80)]);
        assert_eq!(data_elsewhere.as_slice(), [seg(0, 0, 0x200)]);
        let second_at_zero =
            ok(&[load(PF_R, 0, 0x7000, 0x200), load(PF_R | PF_W, 0, 0x9000, 0x80)]);
        assert_eq!(second_at_zero.as_slice(), [seg(0, 0x7000, 0x200)]);
        assert_eq!(second_at_zero.header_vaddr(), Some(0x7000));
    }
}

/// `read_only_segments` reads the ELF header and the program header table and nothing else:
/// `ProgramImage::of_this_program` copies only those out of the running program.
#[test]
fn only_the_elf_header_and_the_table_are_read() {
    for (elf64, big_endian) in [(true, false), (true, true), (false, false), (false, true)] {
        let full = image(elf64, big_endian, &usual_phdrs(), USUAL_LEN);
        let (ehdr_len, phentsize) = if elf64 { (64, 56) } else { (52, 32) };
        let table_end = ehdr_len + usual_phdrs().len() * phentsize;
        let mut headers_only = vec![0; USUAL_LEN];
        headers_only[..table_end].copy_from_slice(&full[..table_end]);
        assert_eq!(read_only_segments(&headers_only), read_only_segments(&full));
        // And all of both: without the last byte of the table it does not parse.
        assert_eq!(read_only_segments(&full[..table_end - 1]), Err(ImageError::Truncated));
    }
}

#[test]
fn file_offset_of_maps_a_vaddr_inside_a_read_only_segment() {
    let segments = read_only_segments(&image(true, false, &usual_phdrs(), USUAL_LEN)).unwrap();
    assert_eq!(segments.file_offset_of(0x1400), Some(0x400));
    assert_eq!(segments.file_offset_of(0x14ff), Some(0x4ff));
    assert_eq!(segments.file_offset_of(0x1500), None); // one past the end
    assert_eq!(segments.file_offset_of(0x13ff), None); // one before the start
    assert_eq!(segments.file_offset_of(0x310), Some(0x310));
    assert_eq!(segments.file_offset_of(0x2510), None); // the writable segment
}

#[test]
fn malformed_headers_are_refused() {
    let good = image(true, false, &usual_phdrs(), USUAL_LEN);
    let refused = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut image = good.clone();
        edit(&mut image);
        read_only_segments(&image).unwrap_err()
    };
    assert_eq!(refused(&|i| i[0] = 0x7e), ImageError::NotElf);
    assert_eq!(refused(&|i| i.truncate(3)), ImageError::NotElf);
    assert_eq!(refused(&|i| i[4] = 3), ImageError::Unsupported); // EI_CLASS
    assert_eq!(refused(&|i| i[4] = 0), ImageError::Unsupported);
    assert_eq!(refused(&|i| i[5] = 0), ImageError::Unsupported); // EI_DATA
    assert_eq!(refused(&|i| i[5] = 3), ImageError::Unsupported);
    assert_eq!(refused(&|i| i.truncate(4)), ImageError::Unsupported);
    assert_eq!(refused(&|i| i.truncate(5)), ImageError::Unsupported);
    assert_eq!(refused(&|i| i[0x36] = 55), ImageError::Unsupported); // e_phentsize < 56
    assert_eq!(refused(&|i| i[0x38..0x3a].copy_from_slice(&[0xff, 0xff])), ImageError::Unsupported); // PN_XNUM
    // The header, or the table, cut short.
    assert_eq!(refused(&|i| i.truncate(0x39)), ImageError::Truncated);
    assert_eq!(refused(&|i| i.truncate(64 + 6 * 56 - 1)), ImageError::Truncated);
    assert_eq!(refused(&|i| i[0x20..0x28].fill(0xff)), ImageError::Truncated); // e_phoff
    // A larger e_phentsize is accepted, and moves every entry after the first.
    let mut wider = good.clone();
    wider[0x36] = 57;
    assert_ne!(read_only_segments(&wider).map(|_| ()), Err(ImageError::Unsupported));

    // A read-only load without PF_R, and one whose file range overflows.
    let unreadable = image(true, false, &[load(PF_X, 0x100, 0x100, 0x10)], 0x200);
    assert_eq!(read_only_segments(&unreadable), Err(ImageError::UnreadableSegment));
    let writable_unreadable = image(true, false, &[load(PF_W, 0x100, 0x100, 0x10)], 0x200);
    assert_eq!(read_only_segments(&writable_unreadable).unwrap().as_slice(), []);
    let overflow = image(true, false, &[load(PF_R, u64::MAX, 0, 1)], 0x200);
    assert_eq!(read_only_segments(&overflow), Err(ImageError::Truncated));
    let at_the_limit = image(true, false, &[load(PF_R, u64::MAX - 1, 0, 1)], 0x200);
    assert_eq!(read_only_segments(&at_the_limit).unwrap().as_slice(), [seg(u64::MAX - 1, 0, 1)]);
}

#[test]
fn at_most_max_segments() {
    let phdrs: Vec<Phdr> = (0..MAX_SEGMENTS as u64).map(|i| load(PF_R, i, i, 1)).collect();
    let len = 64 + (MAX_SEGMENTS + 1) * 56;
    assert_eq!(
        read_only_segments(&image(true, false, &phdrs, len)).unwrap().as_slice().len(),
        MAX_SEGMENTS
    );
    let mut more = phdrs.clone();
    more.push(load(PF_R | PF_W, 0x40, 0x40, 1)); // writable ones do not count
    assert_eq!(
        read_only_segments(&image(true, false, &more, len)).unwrap().as_slice().len(),
        MAX_SEGMENTS
    );
    more.pop();
    more.push(load(PF_R, 0x40, 0x40, 1));
    assert_eq!(
        read_only_segments(&image(true, false, &more, len)),
        Err(ImageError::TooManySegments)
    );
}

#[test]
fn find_slot_wants_exactly_one_magic() {
    let mut image = image(true, false, &usual_phdrs(), USUAL_LEN);
    assert_eq!(find_slot(&image), Err(ImageError::NoSlot));
    put_magic(&mut image, 0x420);
    assert_eq!(find_slot(&image), Ok(0x420));
    // At the very end of the file.
    let end = image.len() - SLOT_MAGIC.len();
    put_magic(&mut image, end);
    assert_eq!(find_slot(&image), Err(ImageError::MultipleSlots));
    image[0x420] ^= 1;
    assert_eq!(find_slot(&image), Ok(end as u64));
    assert_eq!(find_slot(&[]), Err(ImageError::NoSlot));
}

/// The magic with any one bit changed is not a slot: `find_slot` compares a tag of the window,
/// not the bytes, so this pins that the tag tells every byte and bit of the magic apart.
#[test]
fn find_slot_refuses_a_magic_with_any_bit_changed() {
    for byte in 0..SLOT_MAGIC.len() {
        for bit in 0..8 {
            let mut near = SLOT_MAGIC;
            near[byte] ^= 1 << bit;
            assert_eq!(find_slot(&near), Err(ImageError::NoSlot), "byte {byte} bit {bit}");
        }
    }
    assert_eq!(find_slot(&SLOT_MAGIC), Ok(0));
}

/// The test marker is found as the slot is, and is not the slot: an image with one has not the
/// other.
#[test]
fn find_test_marker_wants_exactly_one_marker() {
    let mut image = image(true, false, &usual_phdrs(), USUAL_LEN);
    assert_eq!(find_test_marker(&image), Err(ImageError::NoTestMarker));
    // A slot is no marker.
    put_magic(&mut image, 0x420);
    assert_eq!(find_test_marker(&image), Err(ImageError::NoTestMarker));
    image[0x440..0x450].copy_from_slice(&TEST_MARKER);
    assert_eq!(find_test_marker(&image), Ok(0x440));
    // And a marker is no slot.
    assert_eq!(find_slot(&image), Ok(0x420));
    // At the very end of the file.
    let end = image.len() - TEST_MARKER.len();
    image[end..].copy_from_slice(&TEST_MARKER);
    assert_eq!(find_test_marker(&image), Err(ImageError::MultipleTestMarkers));
    image[0x440] ^= 1;
    assert_eq!(find_test_marker(&image), Ok(end as u64));
    assert_eq!(find_test_marker(&[]), Err(ImageError::NoTestMarker));
}

#[test]
fn find_test_marker_refuses_a_marker_with_any_bit_changed() {
    for byte in 0..TEST_MARKER.len() {
        for bit in 0..8 {
            let mut near = TEST_MARKER;
            near[byte] ^= 1 << bit;
            assert_eq!(
                find_test_marker(&near),
                Err(ImageError::NoTestMarker),
                "byte {byte} bit {bit}"
            );
        }
    }
    assert_eq!(find_test_marker(&TEST_MARKER), Ok(0));
    assert_eq!(find_test_marker(&SLOT_MAGIC), Err(ImageError::NoTestMarker));
    assert_eq!(find_slot(&TEST_MARKER), Err(ImageError::NoSlot));
}
