//! The DER form of a BER value, written out a piece at a time: what a signature "computed
//! upon the ASN.1 DER encoded" value is over when the value arrives in another encoding.

use core::cell::Cell;
use core::cmp::Ordering;

use crate::asn1::codec::{Identifier, Length};
use crate::asn1::header::{is_string_type, segment_tag};
use crate::asn1::tokenizer::{EventSource, StepKind, Tokenizer};
use crate::asn1::util::{saturating_to_u64, tail};
use crate::asn1::{
    Any, Class, Config, Error, ErrorKind, Rules, SliceReader, Tag, ValueCount, ValueError,
};

/// The nesting followed. A value's length is found again at each level above it, so the
/// time a step of work takes grows with the nesting, to this bound.
const DEPTH: usize = 32;

/// Says whether a constructed value under a tag that is not SET's is one, by its depth
/// below the value that is written, which is at 0, and its tag: an `[n] IMPLICIT SET`.
pub(crate) type ImplicitSets<'f> = &'f dyn Fn(usize, Tag) -> bool;

/// No value is a SET under an IMPLICIT tag.
pub(crate) const NO_IMPLICIT_SETS: ImplicitSets<'static> = &|_, _| false;

/// Runs the tokenizer over the whole of `encoding`: the structure, and not what the
/// values hold, which is not for this to judge of a value that was signed.
fn check(encoding: &[u8], config: Config) -> Result<(), Error> {
    let mut source = Tokenizer::<DEPTH>::new(config);
    let mut used = 0;
    loop {
        let step = source.step(tail(encoding, used), true)?;
        used += step.consumed;
        match step.kind {
            StepKind::Done => break,
            StepKind::NeedMore { .. } => {
                return Err(Error::new(ErrorKind::Truncated, saturating_to_u64(encoding.len())));
            }
            _ => {}
        }
    }
    if used != encoding.len() {
        return Err(Error::new(ErrorKind::TrailingData, saturating_to_u64(used)));
    }
    Ok(())
}

/// Whether `encoding`, one value, is in the form [`write_der_form`] writes: its lengths
/// definite and minimal, its strings primitive, its BOOLEANs `FF` or `00` and the members
/// of each SET in order, by tag or by their encodings alone.
pub fn is_der_form(encoding: &[u8], config: &Config) -> bool {
    is_der_form_with(encoding, config, NO_IMPLICIT_SETS)
}

/// [`is_der_form`] of a value in which `sets` names the SETs under IMPLICIT tags.
pub(crate) fn is_der_form_with(encoding: &[u8], config: &Config, sets: ImplicitSets<'_>) -> bool {
    let config = config.clone().with_rules(Rules::DER);
    if check(encoding, config.clone()).is_err() {
        return false;
    }
    // The value itself is at depth 0, so what holds it is one above.
    let top = Members { bytes: encoding, base: 0 };
    members_in_form(false, top, &config, sets, None, true).is_ok()
}

/// The identifier octet of a member as it is ordered by: without the bit that says
/// whether the encoding is constructed, which is no part of the tag.
const fn tag_octet(identifier: u8) -> u8 {
    identifier & !0x20
}

/// The order of two encodings as members of a SET. The members of a SET OF are in
/// ascending order, "the encodings being compared as octet strings with the shorter
/// components being padded at their trailing end with 0-octets" (X.690 11.6), and those
/// of a SET "in an order determined by their tags" (X.690 10.3). Which of the two a SET
/// is cannot be told from its encoding, so the tag is compared first, by its octet less
/// the constructed bit, and then the rest: the members of a SET OF have one tag and one
/// form, and those of a SET have different tags.
fn padded_order(a: &[u8], b: &[u8]) -> Ordering {
    let by_tag = a.first().map(|o| tag_octet(*o)).cmp(&b.first().map(|o| tag_octet(*o)));
    if by_tag != Ordering::Equal {
        return by_tag;
    }
    octet_order(tail(a, 1), tail(b, 1))
}

/// The order of X.690 11.6 alone.
fn octet_order(a: &[u8], b: &[u8]) -> Ordering {
    let common = a.len().min(b.len());
    let (a_head, a_tail) = a.split_at(common);
    let (b_head, b_tail) = b.split_at(common);
    a_head.cmp(b_head).then_with(|| {
        let more = |tail: &[u8]| tail.iter().any(|octet| *octet != 0);
        more(a_tail).cmp(&more(b_tail))
    })
}

/// Whether the members of a SET seen so far are in order: by tag and then by octets, or
/// by octets alone, which differs for a SET OF with members of different forms and is what
/// a DER reader holds one to. A SET in either order is in the DER form and is written as
/// it is.
struct InOrder {
    by_tag: bool,
    by_octets: bool,
}

impl InOrder {
    const fn new() -> Self {
        InOrder { by_tag: true, by_octets: true }
    }

    /// Takes the next pair of neighbours: their first octets in the DER form, and their
    /// order as [`padded_order`] has it. The two orders part only at the first octet.
    fn pair(&mut self, first: (u8, u8), by_tag: Ordering) -> bool {
        let by_octets = first.0.cmp(&first.1).then(by_tag);
        self.by_tag &= by_tag != Ordering::Greater;
        self.by_octets &= by_octets != Ordering::Greater;
        self.by_tag || self.by_octets
    }
}

/// The first octet of `any` in the DER form, in which a string of a universal type is
/// primitive.
fn der_first_octet(any: &Any<'_>) -> u8 {
    let first = any.raw().first().copied().unwrap_or(0);
    if universal_string(any) { tag_octet(first) } else { first }
}

/// The values a constructed value holds: its contents, and where they are in the input.
#[derive(Clone, Copy)]
struct Members<'a> {
    bytes: &'a [u8],
    base: u64,
}

impl<'a> Members<'a> {
    fn of(any: &Any<'a>) -> Self {
        Members { bytes: any.contents(), base: any.header().content_offset() }
    }

    fn reader(self, config: &Config) -> SliceReader<'a> {
        SliceReader::with_base(self.bytes, self.base, config)
    }
}

/// Refuses `members`, of a SET if `set`, unless they are in order, as are the members of
/// every SET in them, and every BOOLEAN in them that is true is `FF`; they are in the DER
/// form but for that. `depth` is that of the value that holds them, `None` for the value
/// written itself. With `ordered` false the order of a SET's members is not looked at.
///
/// # Errors
/// [`ValueError::BooleanNotDER`] at the BOOLEAN's contents, [`ErrorKind::SetOfNotSorted`]
/// at the member that is before its place, and [`ErrorKind::DepthExceeded`].
fn members_in_form(
    set: bool,
    members: Members<'_>,
    config: &Config,
    sets: ImplicitSets<'_>,
    depth: Option<usize>,
    ordered: bool,
) -> Result<(), Error> {
    let child_depth = depth.map_or(0, |depth| depth + 1);
    let mut previous: Option<Any<'_>> = None;
    let mut in_order = InOrder::new();
    let mut reader = members.reader(config);
    while !reader.is_empty() {
        let child: Any<'_> = reader.read()?;
        if child.constructed() {
            if child_depth >= DEPTH {
                return Err(too_deep(&child));
            }
            let inner = child.tag() == Tag::SET || sets(child_depth, child.tag());
            members_in_form(inner, Members::of(&child), config, sets, Some(child_depth), ordered)?;
        } else if child.tag() == Tag::BOOLEAN
            && matches!(child.contents(), [octet] if !matches!(octet, 0x00 | 0xFF))
        {
            // X.690 11.1: "If the encoding represents the boolean value TRUE, its single
            // contents octet shall have all eight bits set to one."
            return Err(Error::value(ValueError::BooleanNotDER, child.header().content_offset()));
        }
        if set
            && ordered
            && let Some(p) = &previous
            && !in_order.pair(
                (der_first_octet(p), der_first_octet(&child)),
                padded_order(p.raw(), child.raw()),
            )
        {
            return Err(Error::new(ErrorKind::SetOfNotSorted, child.header().offset()));
        }
        previous = Some(child);
    }
    Ok(())
}

/// Refuses `encoding`, one value that begins at `base`, unless it is in the form
/// [`is_der_form`] asks for under `config`, with the order of the members of its SETs
/// looked at only if `ordered`: what a reader under DER holds a value to whose signature
/// is over its DER form, so that verifying one it has read never writes it again. What
/// the values hold is not judged, nor the contents of a string, nor a component encoded at
/// its DEFAULT. A value nested past 32 levels is not refused: its form is not followed
/// that far, here or by [`write_der_form`], which refuses it.
///
/// # Errors
/// What the DER rules refuse of the structure of `encoding`, at the place:
/// [`ErrorKind::NonMinimalLength`], [`ErrorKind::IndefiniteNotAllowed`] and
/// [`ErrorKind::ConstructedNotAllowed`] among them, [`ValueError::BooleanNotDER`] and
/// [`ErrorKind::SetOfNotSorted`].
pub(in crate::asn1) fn require_der_form(
    encoding: &[u8],
    base: u64,
    config: &Config,
    ordered: bool,
) -> Result<(), Error> {
    let config = config.clone().with_rules(Rules::DER);
    let top = Members { bytes: encoding, base: 0 };
    let found = check(encoding, config.clone())
        .and_then(|()| members_in_form(false, top, &config, NO_IMPLICIT_SETS, None, ordered));
    match found {
        Err(e) if *e.kind() != ErrorKind::DepthExceeded => Err(e.shifted(base)),
        _ => Ok(()),
    }
}

/// Whether `contents`, the members of a SET, are as [`write_der_form_of_set`] writes them.
pub(crate) fn is_der_form_of_set(contents: &[u8], config: &Config) -> bool {
    let config = config.clone().with_rules(Rules::DER);
    if check(contents, config.clone().with_value_count(ValueCount::Many)).is_err() {
        return false;
    }
    let members = Members { bytes: contents, base: 0 };
    members_in_form(true, members, &config, NO_IMPLICIT_SETS, Some(0), true).is_ok()
}

fn universal_string(any: &Any<'_>) -> bool {
    any.tag().class == Class::Universal && is_string_type(any.tag())
}

fn too_deep(any: &Any<'_>) -> Error {
    Error::new(ErrorKind::DepthExceeded, any.header().offset())
}

/// The octets of a window on a member's DER form, held while another member is compared
/// with it.
const WINDOW: usize = 64;

/// What a walk over a value has: the rules it reads under, and the work it may still do.
/// Putting the members of a SET in order compares their DER forms, which are written
/// again for each comparison, so the work a value may ask for is bounded.
struct Walk<'c> {
    config: &'c Config,
    sets: ImplicitSets<'c>,
    work: &'c Cell<u64>,
}

/// The work the DER form of a value of `len` octets may take, in values and segments of
/// strings read: one walk over a value reads each once for each level it is nested at,
/// and the rest is for putting the members of its SETs in order.
fn work_for(len: usize) -> u64 {
    saturating_to_u64(len).saturating_mul(64).saturating_add(1 << 16)
}

/// The work that the DER forms of the parts of one input may take between them, for a
/// caller that writes a part more than once: what [`write_der_form`] allows one value of
/// the input's length.
pub(crate) struct Work(Cell<u64>);

impl Work {
    pub(crate) fn for_len(len: usize) -> Self {
        Work(Cell::new(work_for(len)))
    }

    /// Takes the work of reading `len` octets, a unit each: for a caller that reads a part
    /// more than once.
    ///
    /// # Errors
    /// [`ErrorKind::CapacityExceeded`] when there is not that much left.
    #[cfg(feature = "digest")]
    pub(crate) fn spend_octets(&self, len: usize) -> Result<(), Error> {
        let left = self.0.get().checked_sub(saturating_to_u64(len));
        self.0.set(left.ok_or(Error::new(ErrorKind::CapacityExceeded, 0))?);
        Ok(())
    }
}

/// The length of the DER form of `ber`, one value under BER, out of `work`.
///
/// # Errors
/// As [`write_der_form`], but for the work of putting SETs in order, which is not done.
pub(crate) fn der_form_len_within(ber: &[u8], config: &Config, work: &Work) -> Result<u64, Error> {
    let config = config.clone().with_rules(Rules::BER);
    check(ber, config.clone())?;
    let any: Any<'_> = crate::asn1::decode_from_slice(ber, &config)?;
    Walk { config: &config, sets: NO_IMPLICIT_SETS, work: &work.0 }.value_len(&any, 0)
}

/// [`write_der_form`] out of `work`, in one walk: `sink` may have been handed the start of
/// the form when this fails.
#[cfg(feature = "digest")]
pub(crate) fn write_der_form_within(
    ber: &[u8],
    config: &Config,
    work: &Work,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), Error> {
    let config = config.clone().with_rules(Rules::BER);
    check(ber, config.clone())?;
    let any: Any<'_> = crate::asn1::decode_from_slice(ber, &config)?;
    Walk { config: &config, sets: NO_IMPLICIT_SETS, work: &work.0 }.write_value(&any, 0, sink)
}

impl Walk<'_> {
    /// Takes one value's worth of work.
    ///
    /// # Errors
    /// [`ErrorKind::CapacityExceeded`] when there is none left.
    fn spend(&self, any: &Any<'_>) -> Result<(), Error> {
        let left = self.work.get().checked_sub(1);
        self.work.set(left.ok_or(Error::new(ErrorKind::CapacityExceeded, any.header().offset()))?);
        Ok(())
    }

    /// Calls `leaf` with the contents of each primitive segment of the string `any`, in
    /// order. Each segment is a value's worth of work.
    fn segments(
        &self,
        any: &Any<'_>,
        segment: Tag,
        depth: usize,
        leaf: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        if !any.constructed() {
            leaf(any.contents());
            return Ok(());
        }
        if depth >= DEPTH {
            return Err(too_deep(any));
        }
        let mut reader = any.contents_reader(self.config);
        while !reader.is_empty() {
            let child: Any<'_> = reader.read()?;
            self.spend(&child)?;
            if child.tag() != segment {
                let kind = ErrorKind::UnexpectedTag { expected: Some(segment), found: child.tag() };
                return Err(Error::new(kind, child.header().offset()));
            }
            self.segments(&child, segment, depth + 1, leaf)?;
        }
        Ok(())
    }

    /// Whether `any`, at `depth`, is a SET: by its tag, or as the caller says.
    fn is_set(&self, any: &Any<'_>, depth: usize) -> bool {
        any.tag() == Tag::SET || (any.constructed() && (self.sets)(depth, any.tag()))
    }

    /// The length of the contents of `any` in the DER form.
    fn contents_len(&self, any: &Any<'_>, depth: usize) -> Result<u64, Error> {
        if !any.constructed() {
            return Ok(saturating_to_u64(any.contents().len()));
        }
        if depth >= DEPTH {
            return Err(too_deep(any));
        }
        let mut len = 0u64;
        if universal_string(any) {
            let bits = any.tag() == Tag::BIT_STRING;
            // Each segment of a BIT STRING has an unused-bits octet, and the whole has one.
            let mut add = |data: &[u8]| {
                let data = saturating_to_u64(data.len());
                len = len.saturating_add(if bits { data.saturating_sub(1) } else { data });
            };
            self.segments(any, segment_tag(any.tag()), depth, &mut add)?;
            return Ok(if bits { len.saturating_add(1) } else { len });
        }
        self.members_len(Members::of(any), depth)
    }

    /// The length of `members`, of a value at `depth`, in the DER form.
    fn members_len(&self, members: Members<'_>, depth: usize) -> Result<u64, Error> {
        let mut len = 0u64;
        let mut reader = members.reader(self.config);
        while !reader.is_empty() {
            let child: Any<'_> = reader.read()?;
            len = len.saturating_add(self.value_len(&child, depth + 1)?);
        }
        Ok(len)
    }

    /// Writes `members`, of a value at `depth` that is a SET if `set`.
    fn write_members(
        &self,
        set: bool,
        members: Members<'_>,
        depth: usize,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        if set && !self.in_order(members, depth)? {
            return self.write_sorted(members, depth, sink);
        }
        let mut reader = members.reader(self.config);
        while !reader.is_empty() {
            let child: Any<'_> = reader.read()?;
            self.write_value(&child, depth + 1, sink)?;
        }
        Ok(())
    }

    fn value_len(&self, any: &Any<'_>, depth: usize) -> Result<u64, Error> {
        self.spend(any)?;
        let contents = self.contents_len(any, depth)?;
        let header = any.header().id().encoded_len() + Length::Definite(contents).encoded_len();
        Ok(contents.saturating_add(saturating_to_u64(header)))
    }

    fn write_value(
        &self,
        any: &Any<'_>,
        depth: usize,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        self.spend(any)?;
        let string = universal_string(any);
        let id = Identifier { tag: any.tag(), constructed: any.constructed() && !string };
        let mut header = [0u8; 15];
        let mut n = id.encode(&mut header)?;
        n += Length::Definite(self.contents_len(any, depth)?)
            .encode(header.get_mut(n..).unwrap_or_default())?;
        sink(header.get(..n).unwrap_or_default());

        if !any.constructed() {
            match any.contents() {
                // "If the encoding represents the boolean value TRUE, its single contents
                // octet shall have all eight bits set to one" (X.690 11.1).
                [octet] if any.tag() == Tag::BOOLEAN && *octet != 0 => sink(&[0xFF]),
                contents => sink(contents),
            }
            return Ok(());
        }
        if string && any.tag() == Tag::BIT_STRING {
            // The unused bits are the last segment's; the others have none.
            let mut unused = 0u8;
            self.segments(any, Tag::BIT_STRING, depth, &mut |data| {
                unused = data.first().copied().unwrap_or(0);
            })?;
            sink(&[unused]);
            return self.segments(any, Tag::BIT_STRING, depth, &mut |data| sink(tail(data, 1)));
        }
        if string {
            return self.segments(any, Tag::OCTET_STRING, depth, sink);
        }
        self.write_members(self.is_set(any, depth), Members::of(any), depth, sink)
    }

    /// Up to [`WINDOW`] octets of the DER form of `any` from its octet `skip`, and how many.
    fn window(
        &self,
        any: &Any<'_>,
        depth: usize,
        skip: u64,
    ) -> Result<([u8; WINDOW], usize), Error> {
        let (mut window, mut filled, mut passed) = ([0u8; WINDOW], 0usize, 0u64);
        self.write_value(any, depth, &mut |piece| {
            let piece_len = saturating_to_u64(piece.len());
            let from = skip.saturating_sub(passed).min(piece_len);
            passed = passed.saturating_add(piece_len);
            let wanted = tail(piece, usize::try_from(from).unwrap_or(usize::MAX));
            let room = window.get_mut(filled..).unwrap_or_default();
            let take = wanted.len().min(room.len());
            if let (Some(dst), Some(src)) = (room.get_mut(..take), wanted.get(..take)) {
                dst.copy_from_slice(src);
                filled += take;
            }
        })?;
        Ok((window, filled))
    }

    /// The order of the DER forms of `a` and `b` as members of a SET, as [`padded_order`]
    /// has it.
    fn order(&self, a: &Any<'_>, b: &Any<'_>, depth: usize) -> Result<Ordering, Error> {
        // `a` is written out against a window on `b` that moves as `a` passes its end; an
        // octet past the end of either is zero.
        let (mut order, mut failed) = (Ordering::Equal, None);
        let (mut window, mut start, mut filled, mut at) = ([0u8; WINDOW], 0u64, 0usize, 0u64);
        let mut ended = false;
        self.write_value(a, depth, &mut |piece| {
            for octet in piece {
                if order != Ordering::Equal || failed.is_some() {
                    return;
                }
                if !ended && at >= start.saturating_add(saturating_to_u64(filled)) {
                    match self.window(b, depth, at) {
                        Ok((next, n)) => (window, start, filled, ended) = (next, at, n, n == 0),
                        Err(e) => failed = Some(e),
                    }
                }
                let index = usize::try_from(at.saturating_sub(start)).unwrap_or(usize::MAX);
                let other = if ended { 0 } else { window.get(index).copied().unwrap_or(0) };
                order = match at {
                    0 => tag_octet(*octet).cmp(&tag_octet(other)),
                    _ => octet.cmp(&other),
                };
                at += 1;
            }
        })?;
        if let Some(e) = failed {
            return Err(e);
        }
        // What `b` has past the end of `a` makes it the greater unless it is all zero.
        while order == Ordering::Equal && !ended {
            let (next, n) = self.window(b, depth, at)?;
            if next.get(..n).unwrap_or_default().iter().any(|octet| *octet != 0) {
                order = Ordering::Less;
            }
            at = at.saturating_add(saturating_to_u64(n));
            ended = n == 0;
        }
        Ok(order)
    }

    /// Whether `members`, of a SET, are in an order of their DER forms.
    fn in_order(&self, members: Members<'_>, depth: usize) -> Result<bool, Error> {
        let mut previous: Option<Any<'_>> = None;
        let mut in_order = InOrder::new();
        let mut reader = members.reader(self.config);
        while !reader.is_empty() {
            let child: Any<'_> = reader.read()?;
            if let Some(previous) = &previous
                && !in_order.pair(
                    (der_first_octet(previous), der_first_octet(&child)),
                    self.order(previous, &child, depth + 1)?,
                )
            {
                return Ok(false);
            }
            previous = Some(child);
        }
        Ok(true)
    }

    /// Writes `members`, of a SET, in the order of their DER forms, by finding the
    /// next for each place: nothing holds them, so they cannot be moved.
    fn write_sorted(
        &self,
        members: Members<'_>,
        depth: usize,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        // The last member written and its place; equal members go in the order they have.
        let mut last: Option<(usize, Any<'_>)> = None;
        loop {
            let mut next: Option<(usize, Any<'_>)> = None;
            let mut reader = members.reader(self.config);
            let mut index = 0usize;
            while !reader.is_empty() {
                let child: Any<'_> = reader.read()?;
                let after_last = match &last {
                    None => true,
                    Some((at, written)) => match self.order(&child, written, depth + 1)? {
                        Ordering::Greater => true,
                        Ordering::Equal => index > *at,
                        Ordering::Less => false,
                    },
                };
                if after_last
                    && match &next {
                        None => true,
                        Some((_, least)) => self.order(&child, least, depth + 1)? == Ordering::Less,
                    }
                {
                    next = Some((index, child));
                }
                index += 1;
            }
            let Some((at, member)) = next else { return Ok(()) };
            self.write_value(&member, depth + 1, sink)?;
            last = Some((at, member));
        }
    }
}

/// Hands `sink` the DER form of `ber`, one value under BER, a piece at a time: every
/// length definite and minimal, every string of a universal type primitive, a BOOLEAN
/// that is true as `FF`, and the members of every SET in order: by tag, and members of
/// one tag, as those of a SET OF are, in the ascending order of their encodings. A SET
/// whose members are already in the order of their encodings alone, as a DER reader holds
/// a SET OF to, is left in it; the two differ for members of different forms, and one in
/// neither is written by tag. Nothing is buffered, so a value of any length is written.
///
/// What cannot be told without the value's type is left as it is: a SET or a string under
/// a tag that is not its own, a component encoded at its DEFAULT, and the bits of a BIT
/// STRING that are not used. What the values hold is not looked at.
///
/// # Errors
/// What the BER rules refuse of the structure of `ber`, a segment of a string that is of
/// another type, [`ErrorKind::TrailingData`] for octets after the value,
/// [`ErrorKind::DepthExceeded`] past 32 levels, and [`ErrorKind::CapacityExceeded`] for a
/// value whose SETs would take more work to put in order than 64 steps for each of its
/// octets and 65 536 more, a step being a value or a segment of a string read: SETs out of
/// order inside one another cost that at a few levels, whatever the length. `sink` has then
/// been handed nothing.
pub fn write_der_form(
    ber: &[u8],
    config: &Config,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), Error> {
    write_der_form_with(ber, config, NO_IMPLICIT_SETS, sink)
}

/// [`write_der_form`] of a value in which `sets` names the SETs under IMPLICIT tags.
pub(crate) fn write_der_form_with(
    ber: &[u8],
    config: &Config,
    sets: ImplicitSets<'_>,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), Error> {
    let config = config.clone().with_rules(Rules::BER);
    check(ber, config.clone())?;
    let any: Any<'_> = crate::asn1::decode_from_slice(ber, &config)?;
    let work = Cell::new(work_for(ber.len()));
    // A walk that writes nothing finds what would stop the one that writes: a string's
    // segment of another type, and more work than is allowed.
    let walk = Walk { config: &config, sets, work: &work };
    walk.write_value(&any, 0, &mut |_| {})?;
    work.set(work_for(ber.len()));
    walk.write_value(&any, 0, sink)
}

/// Hands `sink` the DER form of a SET whose members are `contents`, under BER, as
/// [`write_der_form`] would that of the SET: for one that is in the message under another
/// tag, as the attributes a CMS signature is over are (RFC 5652 Section 5.4).
///
/// # Errors
/// As [`write_der_form`].
pub(crate) fn write_der_form_of_set(
    contents: &[u8],
    config: &Config,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), Error> {
    let config = config.clone().with_rules(Rules::BER);
    check(contents, config.clone().with_value_count(ValueCount::Many))?;
    let members = Members { bytes: contents, base: 0 };
    let work = Cell::new(0);
    let walk = Walk { config: &config, sets: NO_IMPLICIT_SETS, work: &work };
    let write = |sink: &mut dyn FnMut(&[u8])| {
        work.set(work_for(contents.len()));
        let id = Identifier { tag: Tag::SET, constructed: true };
        let mut header = [0u8; 15];
        let mut n = id.encode(&mut header)?;
        n += Length::Definite(walk.members_len(members, 0)?)
            .encode(header.get_mut(n..).unwrap_or_default())?;
        sink(header.get(..n).unwrap_or_default());
        walk.write_members(true, members, 0, sink)
    };
    write(&mut |_| {})?;
    write(sink)
}
