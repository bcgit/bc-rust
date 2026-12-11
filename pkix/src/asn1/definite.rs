//! BER re-encoded with definite lengths and primitive strings, which is the form the types
//! that borrow their contents can read.

use crate::asn1::codec::{Identifier, Length};
use crate::asn1::filters::StringReassembler;
use crate::asn1::header::is_string_type;
use crate::asn1::tokenizer::{Event, EventSource, StepKind, Tokenizer};
use crate::asn1::util::{insufficient, saturating_to_u64, tail};
use crate::asn1::{Class, Config, Error, ErrorKind, Rules, Tag};

/// The nesting [`definite_out`] follows.
const DEPTH: usize = 32;

/// Room for a header: an identifier of up to six octets and a length of up to nine.
const HEADER_ROOM: usize = 15;

/// Says whether a constructed value that is not of a universal type is a string under an
/// IMPLICIT tag, whose contents are then its segments, as CMS's `encryptedContent [0]
/// IMPLICIT OCTET STRING` is. It is given the identifiers of the values open around it,
/// outermost first, and last its own.
pub type ImplicitStrings<'f> = &'f dyn Fn(&[Identifier]) -> bool;

/// No value is a string under an IMPLICIT tag.
pub const NO_IMPLICIT_STRINGS: ImplicitStrings<'static> = &|_| false;

/// Says whether a value is copied as it was read, header and all, where another would be
/// written again: what a signature may be over is, so that it can still be checked over
/// those octets. It is given what [`ImplicitStrings`] is.
pub type ValuesAsRead<'f> = &'f dyn Fn(&[Identifier]) -> bool;

/// No value is copied as it was read.
pub const NO_VALUES_AS_READ: ValuesAsRead<'static> = &|_| false;

/// A length of `out` that serves [`definite_out`] for any input of `ber_len` octets: half
/// as much again, which a constructed BIT STRING of no segments grows by when it is given
/// its unused-bits octet, a 256th for lengths that take more octets in the definite form,
/// and the room an open value's header is given until its length is known.
pub const fn definite_len(ber_len: usize) -> usize {
    ber_len
        .saturating_add(ber_len / 2)
        .saturating_add(ber_len / 256)
        .saturating_add(HEADER_ROOM * DEPTH + DEPTH)
}

fn too_deep(at: u64) -> Error {
    Error::new(ErrorKind::DepthExceeded, at)
}

/// Whether `ber`, one value under BER, has a string in the constructed form: of a universal
/// string type, or one `implicit` names. One without reads as it is under
/// [`Config::BER`]; one with is first put through [`definite_out`].
///
/// # Errors
/// What the BER rules refuse of the value's headers, and [`ErrorKind::DepthExceeded`] past
/// 32 levels.
pub fn has_constructed_strings(
    ber: &[u8],
    config: &Config,
    implicit: ImplicitStrings<'_>,
) -> Result<bool, Error> {
    let mut tokenizer = Tokenizer::<DEPTH>::new(config.clone().with_rules(Rules::Ber));
    let mut path = [Identifier { tag: Tag::EOC, constructed: false }; DEPTH];
    let mut used = 0;
    loop {
        let step = tokenizer.step(tail(ber, used), true)?;
        used += step.consumed;
        match step.kind {
            StepKind::Event(Event::Header { header, depth }) => {
                let id = header.id();
                *path.get_mut(depth).ok_or_else(|| too_deep(header.offset()))? = id;
                let universal = id.tag.class == Class::Universal;
                if id.constructed
                    && (is_string_type(id.tag)
                        || (!universal && implicit(path.get(..=depth).unwrap_or(&[]))))
                {
                    return Ok(true);
                }
            }
            StepKind::Event(_) | StepKind::Skipped => {}
            StepKind::Done => return Ok(false),
            StepKind::NeedMore { .. } => {
                return Err(Error::new(ErrorKind::Truncated, saturating_to_u64(ber.len())));
            }
        }
    }
}

/// A value that is open: where its header goes, and what it is.
#[derive(Clone, Copy)]
struct Open {
    id: Identifier,
    at: usize,
}

/// Re-encodes `ber`, one value under BER, into the front of `out` with every length in the
/// definite form and every string primitive, and returns the length written. Contents are
/// copied as they are, so the result is DER only as far as the input's values were.
///
/// A string is one of a universal string type or one `implicit` names; a constructed string
/// under any other tag keeps its form. A value `as_read` names is copied as it is, with
/// whatever lengths and strings it has. `out` is zeroized first, and nothing of the value is left past the length
/// returned.
///
/// # Errors
/// What the BER rules refuse of the value's headers and of a constructed string's segments,
/// [`ErrorKind::TrailingData`] for octets after the value, [`ErrorKind::DepthExceeded`]
/// past 32 levels, and [`ErrorKind::InsufficientSize`] if `out` is too short, which one of
/// [`definite_len`] octets never is.
pub fn definite_out(
    ber: &[u8],
    out: &mut [u8],
    config: &Config,
    implicit: ImplicitStrings<'_>,
    as_read: ValuesAsRead<'_>,
) -> Result<usize, Error> {
    out.fill(0);
    let result = reencode(ber, out, config, implicit, as_read);
    match result {
        Ok(len) => out.get_mut(len..).unwrap_or_default().fill(0),
        Err(_) => out.fill(0),
    }
    result
}

/// [`definite_out`] without the clearing of `out` before and after, for a caller that
/// writes several values into one buffer it clears itself.
pub(crate) fn reencode(
    ber: &[u8],
    out: &mut [u8],
    config: &Config,
    implicit: ImplicitStrings<'_>,
    as_read: ValuesAsRead<'_>,
) -> Result<usize, Error> {
    let config = config.clone().with_rules(Rules::Ber);
    let mut source = StringReassembler::new(Tokenizer::<DEPTH>::new(config));
    let none = Open { id: Identifier { tag: Tag::EOC, constructed: false }, at: 0 };
    let mut open = [none; DEPTH];
    let mut path = [none.id; DEPTH];
    // The depth of an open string under an IMPLICIT tag, whose children are its segments.
    let mut segments_of: Option<usize> = None;
    // The depth of an open value that is copied as it was read, when it ends.
    let mut copied: Option<usize> = None;
    let (mut used, mut pos) = (0usize, 0usize);
    loop {
        let step = source.step(tail(ber, used), true)?;
        used += step.consumed;
        let event = match step.kind {
            StepKind::Event(event) => event,
            StepKind::Skipped => continue,
            StepKind::Done => break,
            StepKind::NeedMore { .. } => {
                return Err(Error::new(ErrorKind::Truncated, saturating_to_u64(ber.len())));
            }
        };
        match event {
            Event::Header { .. } | Event::Content(_) if copied.is_some() => {}
            Event::End { depth, start, end, .. } if copied.is_some() => {
                if copied != Some(depth) {
                    continue;
                }
                copied = None;
                let from = usize::try_from(start).unwrap_or(usize::MAX);
                let to = usize::try_from(end).unwrap_or(usize::MAX);
                let value = ber.get(from..to).unwrap_or_default();
                let stop = pos.saturating_add(value.len());
                let dst = out.get_mut(pos..stop).ok_or_else(|| insufficient(stop, start))?;
                dst.copy_from_slice(value);
                pos = stop;
            }
            Event::Header { header, depth } => {
                let mut id = header.id();
                if let Some(string) = segments_of {
                    // A segment: its contents join the string's, and its header goes.
                    if depth != string + 1 || id.tag != Tag::OCTET_STRING {
                        let kind = ErrorKind::UnexpectedTag {
                            expected: Some(Tag::OCTET_STRING),
                            found: id.tag,
                        };
                        return Err(Error::new(kind, header.offset()));
                    }
                    continue;
                }
                *path.get_mut(depth).ok_or_else(|| too_deep(header.offset()))? = id;
                if as_read(path.get(..=depth).unwrap_or(&[])) {
                    copied = Some(depth);
                    continue;
                }
                if id.constructed
                    && id.tag.class != Class::Universal
                    && implicit(path.get(..=depth).unwrap_or(&[]))
                {
                    segments_of = Some(depth);
                    id.constructed = false;
                }
                *open.get_mut(depth).ok_or_else(|| too_deep(header.offset()))? =
                    Open { id, at: pos };
                pos = pos.saturating_add(HEADER_ROOM);
                if id.tag == Tag::BIT_STRING {
                    // The unused-bits octet, which is known when the string ends.
                    pos = pos.saturating_add(1);
                }
                if pos > out.len() {
                    return Err(insufficient(pos, header.offset()));
                }
            }
            Event::Content(chunk) => {
                let end = pos.saturating_add(chunk.len());
                let dst = out.get_mut(pos..end).ok_or_else(|| insufficient(end, 0))?;
                dst.copy_from_slice(chunk);
                pos = end;
            }
            Event::End { depth, start, .. } => {
                match segments_of {
                    Some(string) if depth > string => continue,
                    Some(_) => segments_of = None,
                    None => {}
                }
                let Open { id, at } = *open.get(depth).ok_or_else(|| too_deep(start))?;
                let body = at.saturating_add(HEADER_ROOM);
                if id.tag == Tag::BIT_STRING
                    && let Some(unused) = out.get_mut(body)
                {
                    *unused = source.last_unused_bits().unwrap_or(0);
                }
                let len = pos.saturating_sub(body);
                let mut header = [0u8; HEADER_ROOM];
                let mut n = id.encode(&mut header)?;
                n += Length::Definite(saturating_to_u64(len))
                    .encode(header.get_mut(n..).unwrap_or_default())?;
                // The contents move down to follow the header, and what they leave is cleared.
                let moved = at.saturating_add(n);
                out.copy_within(body..pos, moved);
                if let (Some(dst), Some(src)) = (out.get_mut(at..moved), header.get(..n)) {
                    dst.copy_from_slice(src);
                }
                let end = moved.saturating_add(len);
                out.get_mut(end..pos).unwrap_or_default().fill(0);
                pos = end;
            }
        }
    }
    if used != ber.len() {
        return Err(Error::new(ErrorKind::TrailingData, saturating_to_u64(used)));
    }
    Ok(pos)
}

/// Writes the value `id` with the contents `body` writes into the front of `out`, and
/// returns its length: for a caller that re-encodes a value around contents whose length is
/// known only once they are written. `body` is given the room after the header's and
/// returns the length it wrote.
#[cfg(feature = "pbe")]
pub(crate) fn wrap_out<E: From<Error>>(
    id: Identifier,
    out: &mut [u8],
    body: impl FnOnce(&mut [u8]) -> Result<usize, E>,
) -> Result<usize, E> {
    let room = out.get_mut(HEADER_ROOM..).ok_or_else(|| insufficient(HEADER_ROOM, 0))?;
    let len = body(room)?;
    let mut header = [0u8; HEADER_ROOM];
    let mut n = id.encode(&mut header)?;
    n +=
        Length::Definite(saturating_to_u64(len)).encode(header.get_mut(n..).unwrap_or_default())?;
    let end = HEADER_ROOM.saturating_add(len);
    if end > out.len() {
        return Err(insufficient(end, 0).into());
    }
    out.copy_within(HEADER_ROOM..end, n);
    if let (Some(dst), Some(src)) = (out.get_mut(..n), header.get(..n)) {
        dst.copy_from_slice(src);
    }
    let total = n.saturating_add(len);
    out.get_mut(total..end).unwrap_or_default().fill(0);
    Ok(total)
}
