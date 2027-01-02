//! DER put into BER that is not DER, for tests of what is verified over the DER form.

/// One TLV at the front of `der`, split into its header's length and the whole of it, and
/// what follows.
fn split(der: &[u8]) -> (usize, &[u8], &[u8]) {
    let (header, len) = match der[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        other => panic!("length octet {other:02x}"),
    };
    (header, &der[..header + len], &der[header + len..])
}

/// `der`, one TLV, in BER that reads into the same types: every constructed value with an
/// indefinite length, every primitive one with its length in the long form, and a BOOLEAN
/// that is true as `01`.
#[allow(dead_code)]
pub fn ber_of(der: &[u8]) -> Vec<u8> {
    ber_around(der, &|_| false)
}

/// [`ber_of`] with the values that `keep` picks as they are.
#[allow(dead_code)]
pub fn ber_around(der: &[u8], keep: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    if keep(der) {
        return der.to_vec();
    }
    let (header, tlv, rest) = split(der);
    assert!(rest.is_empty());
    let contents = &tlv[header..];
    let mut out = vec![tlv[0]];
    if tlv[0] & 0x20 != 0 {
        out.push(0x80);
        let mut members = contents;
        while !members.is_empty() {
            let (_, member, after) = split(members);
            out.extend(ber_around(member, keep));
            members = after;
        }
        out.extend([0, 0]);
    } else {
        let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
        out.extend([0x82, len[0], len[1]]);
        match (tlv[0], contents) {
            (0x01, [0xFF]) => out.push(0x01),
            _ => out.extend_from_slice(contents),
        }
    }
    out
}

/// `der`, one constructed TLV, with the member that `path` leads to, by the place of a
/// member in each value on the way and `usize::MAX` for the last, replaced by what `new`
/// makes of it, and the lengths above it put right.
#[allow(dead_code)]
pub fn replace_member(der: &[u8], path: &[usize], new: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let Some((place, below)) = path.split_first() else { return new(der) };
    let (header, tlv, _) = split(der);
    let mut members = Vec::new();
    let mut rest = &tlv[header..];
    while !rest.is_empty() {
        let (_, member, after) = split(rest);
        members.push(member.to_vec());
        rest = after;
    }
    let place = (*place).min(members.len() - 1);
    members[place] = replace_member(&members[place], below, new);
    let contents = members.concat();
    let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
    [&[tlv[0], 0x82, len[0], len[1]][..], &contents].concat()
}
