//! The numbers of a message's body parts, RFC 10002 Section 3.2.2, and what refers to a part
//! by them.

use crate::asn1::{Asn1, Decode, Error, SequenceOf, SequenceOfIter, SliceReader, Tag};

use crate::cmc::error::CMCError;
use crate::cmc::message::{OtherMsg, TaggedAttribute, TaggedContentInfo, TaggedRequest};

/// `BodyPartID ::= INTEGER(0..4294967295)` (RFC 10002 Section 3.2.2): the number of a part of
/// a [`PKIData`](crate::cmc::PKIData) or [`PKIResponse`](crate::cmc::PKIResponse), by which a
/// control, or a status in the answer, refers to it. Any other integer does not decode.
#[derive(Asn1, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[asn1(transparent)]
pub struct BodyPartID(pub u32);

impl BodyPartID {
    /// 0, "reserved for use as the reference to the current PKIData object": what a reference
    /// has for the message as a whole, and no part is numbered.
    pub const CURRENT: BodyPartID = BodyPartID(0);
}

impl core::fmt::Display for BodyPartID {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.0, f)
    }
}

/// `BodyPartPath ::= SEQUENCE SIZE (1..MAX) OF BodyPartID` (RFC 10002 Section 3.2.2), "a path
/// of body part identifiers moving through nesting": each number but the last is that of a
/// `cmsSequence` member with a message inside it, in which the next one is looked up.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct BodyPartPath<'a>(pub SequenceOf<'a, BodyPartID>);

impl<'a> BodyPartPath<'a> {
    /// The numbers, the outermost message's first. One that is out of range is an error here,
    /// and not when the path is decoded.
    pub fn iter(&self) -> SequenceOfIter<'a, BodyPartID> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The path of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(ids: &'a [BodyPartID]) -> Self {
        BodyPartPath(SequenceOf::from_slice(ids))
    }
}

/// `BodyPartList ::= SEQUENCE SIZE (1..MAX) OF BodyPartID` (RFC 10002 Section 3.2.2): parts of
/// one message.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct BodyPartList<'a>(pub SequenceOf<'a, BodyPartID>);

impl<'a> BodyPartList<'a> {
    /// The numbers, in order. One that is out of range is an error here, and not when the
    /// list is decoded.
    pub fn iter(&self) -> SequenceOfIter<'a, BodyPartID> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The list of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(ids: &'a [BodyPartID]) -> Self {
        BodyPartList(SequenceOf::from_slice(ids))
    }
}

/// `BodyPartReference ::= CHOICE { bodyPartID BodyPartID, bodyPartPath BodyPartPath }` (RFC
/// 10002 Section 6.1.1).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum BodyPartReference<'a> {
    /// A part of the message itself.
    BodyPartID(BodyPartID),
    /// A part of a message nested in it.
    BodyPartPath(BodyPartPath<'a>),
}

impl BodyPartReference<'_> {
    /// The reference as a path, which for a number is that number alone: the two are followed
    /// in one way, with [`PKIData::resolve`](crate::cmc::PKIData::resolve).
    pub fn path(&self) -> BodyPartPath<'_> {
        match self {
            BodyPartReference::BodyPartID(id) => {
                BodyPartPath::from_slice(core::slice::from_ref(id))
            }
            BodyPartReference::BodyPartPath(path) => path.clone(),
        }
    }

    /// The number, if the reference is one number or a path of one. The whole path is read.
    pub(in crate::cmc) fn sole_number(&self) -> Result<Option<BodyPartID>, CMCError> {
        let (mut first, mut count) = (None, 0usize);
        for id in self.path().iter() {
            first = first.or(Some(id?));
            count = count.saturating_add(1);
        }
        Ok(first.filter(|_| count == 1))
    }
}

/// What a [`BodyPartID`] names in a message, from [`PKIData::find`](crate::cmc::PKIData::find)
/// or [`PKIResponse::find`](crate::cmc::PKIResponse::find).
// A lookup's answer, which is taken apart where it is had; the request sets the size.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum BodyPart<'a> {
    /// The message itself, for [`BodyPartID::CURRENT`].
    Current,
    /// A member of `controlSequence`.
    Control(TaggedAttribute<'a>),
    /// A member of `reqSequence`.
    Request(TaggedRequest<'a>),
    /// A member of `cmsSequence`.
    ContentInfo(TaggedContentInfo<'a>),
    /// A member of `otherMsgSequence`.
    OtherMsg(OtherMsg<'a>),
}

/// The numbers that are sorted at a time, of sequences whose numbers do not ascend.
const WINDOW: usize = 2048;

/// The most parts such sequences may have together, which makes two windows of them. It is
/// [`CMCError::TooManyBodyParts`]'s.
const MAX_UNORDERED: usize = 4096;
const _: () = assert!(MAX_UNORDERED == 2 * WINDOW);

/// A member of one of a message's sequences.
pub(in crate::cmc) trait Numbered<'a>: Decode<'a> + Clone {
    /// The number of a member that has been decoded, or built.
    fn number(&self) -> Result<BodyPartID, CMCError>;

    /// Reads the next member, and of it only the number.
    fn read_number(reader: &mut SliceReader<'a>) -> Result<BodyPartID, Error> {
        reader.read_sequence(first_member)
    }
}

/// Reads the number that is the first member of `contents`, and passes over the rest.
pub(in crate::cmc) fn first_member(contents: &mut SliceReader<'_>) -> Result<BodyPartID, Error> {
    let id = contents.read()?;
    contents.read_contents()?;
    Ok(id)
}

impl<'a> Numbered<'a> for TaggedAttribute<'a> {
    fn number(&self) -> Result<BodyPartID, CMCError> {
        Ok(self.body_part_id)
    }
}

impl<'a> Numbered<'a> for TaggedContentInfo<'a> {
    fn number(&self) -> Result<BodyPartID, CMCError> {
        Ok(self.body_part_id)
    }
}

impl<'a> Numbered<'a> for OtherMsg<'a> {
    fn number(&self) -> Result<BodyPartID, CMCError> {
        Ok(self.body_part_id)
    }
}

impl<'a> Numbered<'a> for TaggedRequest<'a> {
    fn number(&self) -> Result<BodyPartID, CMCError> {
        self.body_part_id()
    }

    fn read_number(reader: &mut SliceReader<'a>) -> Result<BodyPartID, Error> {
        // "Body part identifiers are encoded in the certReqIds field for CertReqMsg objects
        // (in a TaggedRequest) or in the bodyPartID field of the other objects" (RFC 10002
        // Section 3.2.2). The tags replace those of the SEQUENCEs.
        if reader.peek_tag()? == Some(Tag::context(1)) {
            return reader.read_tlv_with(None, |_, cert_req_msg| {
                let id = cert_req_msg.read_sequence(first_member)?;
                cert_req_msg.read_contents()?;
                Ok(id)
            });
        }
        if reader.peek_tag()? == Some(Tag::context(2)) {
            return reader.read_tlv_with(None, |_, orm| first_member(orm));
        }
        reader.read_tlv_with(Some(Tag::context(0)), |_, tcr| first_member(tcr))
    }
}

/// The numbers of `members` in turn, and then `None`.
fn numbers<'a, T: Numbered<'a>>(
    members: &SequenceOf<'a, T>,
) -> impl FnMut() -> Result<Option<BodyPartID>, CMCError> + use<'a, T> {
    let (mut encoded, mut items) = (members.encoded(), members.iter());
    move || {
        #[cfg(test)]
        tests::count_a_read();
        if let Some(reader) = &mut encoded {
            return match reader.is_empty() {
                true => Ok(None),
                false => Ok(Some(T::read_number(reader)?)),
            };
        }
        items.next().map(|member| member?.number()).transpose()
    }
}

/// One of a message's sequences, whatever its members are.
pub(in crate::cmc) trait Members {
    fn count(&self) -> usize;

    fn for_each_number(
        &self,
        each: &mut dyn FnMut(BodyPartID) -> Result<(), CMCError>,
    ) -> Result<(), CMCError>;

    /// Whether no number is less than the one before it. One that is 0 is an error.
    fn ascends(&self) -> Result<bool, CMCError> {
        let (mut last, mut ascending) = (BodyPartID::CURRENT, true);
        self.for_each_number(&mut |id| {
            if id == BodyPartID::CURRENT {
                return Err(CMCError::ReservedBodyPartID);
            }
            ascending &= id >= last;
            last = id;
            Ok(())
        })?;
        Ok(ascending)
    }
}

impl<'a, T: Numbered<'a>> Members for SequenceOf<'a, T> {
    fn count(&self) -> usize {
        self.len()
    }

    fn for_each_number(
        &self,
        each: &mut dyn FnMut(BodyPartID) -> Result<(), CMCError>,
    ) -> Result<(), CMCError> {
        let mut next = numbers(self);
        while let Some(id) = next()? {
            each(id)?;
        }
        Ok(())
    }
}

/// The numbers of the sequences that are out of order, in order: each pass over them takes
/// the smallest [`WINDOW`] above those before.
struct Sorted<'m> {
    sequences: [Option<&'m dyn Members>; 4],
    /// The parts that no pass has taken.
    left: usize,
    window: [BodyPartID; WINDOW],
    len: usize,
    /// The numbers of the window that have been given out.
    given: usize,
}

impl Sorted<'_> {
    /// Takes the next window. A number repeated in these sequences meets itself in the window
    /// that takes it.
    fn fill(&mut self) -> Result<(), CMCError> {
        let above = self.window.get(..self.len).and_then(<[_]>::last).copied();
        let (mut len, window) = (0usize, &mut self.window);
        for sequence in self.sequences.iter().flatten() {
            sequence.for_each_number(&mut |id| {
                if Some(id) <= above {
                    return Ok(());
                }
                let place = match window.get(..len).unwrap_or_default().binary_search(&id) {
                    Ok(_) => return Err(CMCError::RepeatedBodyPartID(id)),
                    Err(place) => place,
                };
                // A full window loses its largest number to a smaller one, and the next pass
                // takes it.
                len = len.saturating_add(1).min(WINDOW);
                if let Some(tail @ [_, ..]) = window.get_mut(place..len) {
                    tail.copy_within(..tail.len() - 1, 1);
                    tail[0] = id;
                }
                Ok(())
            })?;
        }
        (self.len, self.given) = (len, 0);
        self.left = self.left.saturating_sub(len);
        Ok(())
    }

    fn next(&mut self) -> Result<Option<BodyPartID>, CMCError> {
        if self.given == self.len && self.left > 0 {
            self.fill()?;
        }
        let id = self.window.get(..self.len).and_then(|window| window.get(self.given)).copied();
        self.given = self.given.saturating_add(1);
        Ok(id)
    }
}

type Source<'s> = &'s mut dyn FnMut() -> Result<Option<BodyPartID>, CMCError>;

/// Merges `sources`, each of which ascends: a repeated number comes out of the merge twice
/// running.
fn merge<const N: usize>(mut sources: [Source<'_>; N]) -> Result<(), CMCError> {
    let mut heads = [None; N];
    for (source, head) in sources.iter_mut().zip(&mut heads) {
        *head = source()?;
    }
    let mut last = BodyPartID::CURRENT;
    loop {
        let heads = sources.iter_mut().zip(&mut heads);
        let least = heads.filter_map(|(source, head)| head.map(|id| (id, source, head)));
        let Some((id, source, head)) = least.min_by_key(|(id, ..)| *id) else { return Ok(()) };
        if id == last {
            return Err(CMCError::RepeatedBodyPartID(id));
        }
        last = id;
        *head = source()?;
    }
}

/// Where a member of a sequence is.
enum Place<'a> {
    /// At the start of what is left of the encoded sequence.
    Encoded(SliceReader<'a>),
    /// So many members into a sequence that was not decoded.
    Index(usize),
}

impl<'a> Place<'a> {
    /// Decodes the member here, which is one of `members`.
    fn read<T: Numbered<'a>>(self, members: &SequenceOf<'a, T>) -> Result<Option<T>, CMCError> {
        Ok(match self {
            Place::Encoded(mut reader) => Some(reader.read()?),
            Place::Index(index) => members.iter().nth(index).transpose()?,
        })
    }
}

/// Where the member of `members` numbered `id` is, of whose numbers each is read and nothing
/// else. `found` is whether a part with the number was met before, here or in another sequence.
fn place_of<'a, T: Numbered<'a>>(
    members: &SequenceOf<'a, T>,
    id: BodyPartID,
    found: &mut bool,
) -> Result<Option<Place<'a>>, CMCError> {
    let (mut place, mut reader, mut items) = (None, members.encoded(), members.iter().enumerate());
    loop {
        #[cfg(test)]
        tests::count_a_read();
        let (here, number) = if let Some(reader) = &mut reader {
            if reader.is_empty() {
                return Ok(place);
            }
            (Place::Encoded(reader.clone()), T::read_number(reader)?)
        } else {
            let Some((index, member)) = items.next() else { return Ok(place) };
            (Place::Index(index), member?.number()?)
        };
        if number == id {
            if core::mem::replace(found, true) {
                return Err(CMCError::RepeatedBodyPartID(id));
            }
            place = Some(here);
        }
    }
}

/// Checks that no two `members` have one number and that none is 0, in two passes, or three where
/// the numbers do not ascend.
#[cfg(feature = "mac")]
pub(in crate::cmc) fn check_distinct(members: &dyn Members) -> Result<(), CMCError> {
    if !members.ascends()? {
        return check_distinct_unordered(members);
    }
    let mut last = BodyPartID::CURRENT;
    members.for_each_number(&mut |id| match core::mem::replace(&mut last, id) == id {
        true => Err(CMCError::RepeatedBodyPartID(id)),
        false => Ok(()),
    })
}

/// Apart, for the window on its stack.
#[cfg(feature = "mac")]
#[inline(never)]
fn check_distinct_unordered(members: &dyn Members) -> Result<(), CMCError> {
    let left = members.count();
    if left > MAX_UNORDERED {
        return Err(CMCError::TooManyBodyParts);
    }
    let (sequences, window) = ([Some(members), None, None, None], [BodyPartID::CURRENT; WINDOW]);
    let mut sorted = Sorted { sequences, left, window, len: 0, given: 0 };
    while sorted.next()?.is_some() {}
    Ok(())
}

/// A place in the members of a decoded sequence, for one search after another: each starts where
/// the one before it found its member, so that those in the order of the sequence are one pass.
#[cfg(feature = "mac")]
pub(in crate::cmc) struct Search<'a> {
    all: SliceReader<'a>,
    at: SliceReader<'a>,
}

#[cfg(feature = "mac")]
impl<'a> Search<'a> {
    /// `None` for a sequence that was not decoded.
    pub(in crate::cmc) fn new<T>(members: &SequenceOf<'a, T>) -> Option<Self> {
        let all = members.encoded()?;
        Some(Search { at: all.clone(), all })
    }

    /// The length of the members together.
    pub(in crate::cmc) fn octets(&self) -> u64 {
        u64::try_from(self.all.remaining().len()).unwrap_or(u64::MAX)
    }

    /// The first member that `take`, which reads one, gives something for, from the place on and
    /// then from the start up to it. The octets of each member read are taken from `left`, and
    /// too few left is [`CMCError::TooManyBodyParts`]: one member may be as long as the message.
    pub(in crate::cmc) fn find<R>(
        &mut self,
        left: &mut u64,
        take: &mut dyn FnMut(&mut SliceReader<'a>) -> Result<Option<R>, CMCError>,
    ) -> Result<Option<R>, CMCError> {
        // Once there are none left, nothing more is read.
        if *left == 0 {
            return Err(CMCError::TooManyBodyParts);
        }
        let (mut reader, mut round) = (self.at.clone(), false);
        loop {
            if reader.is_empty() && !round {
                (reader, round) = (self.all.clone(), true);
            }
            if reader.is_empty() || (round && reader.offset() >= self.at.offset()) {
                return Ok(None);
            }
            #[cfg(test)]
            tests::count_a_read();
            let (start, found) = (reader.offset(), take(&mut reader)?);
            let len = reader.offset().saturating_sub(start);
            *left = left.saturating_sub(len);
            if *left == 0 {
                return Err(CMCError::TooManyBodyParts);
            }
            if let Some(found) = found {
                self.at = reader;
                return Ok(Some(found));
            }
        }
    }
}

/// A message's sequences, for what is done over all its parts.
pub(in crate::cmc) struct Parts<'p, 'a> {
    pub(in crate::cmc) controls: &'p SequenceOf<'a, TaggedAttribute<'a>>,
    /// `None` in a PKIResponse, which has none.
    pub(in crate::cmc) requests: Option<&'p SequenceOf<'a, TaggedRequest<'a>>>,
    pub(in crate::cmc) content_infos: &'p SequenceOf<'a, TaggedContentInfo<'a>>,
    pub(in crate::cmc) other_msgs: &'p SequenceOf<'a, OtherMsg<'a>>,
}

impl<'a> Parts<'_, 'a> {
    fn sequences(&self) -> [Option<&dyn Members>; 4] {
        [
            Some(self.controls),
            self.requests.map(|requests| requests as &dyn Members),
            Some(self.content_infos),
            Some(self.other_msgs),
        ]
    }

    /// The part numbered `id`, if only one is.
    pub(in crate::cmc) fn find(&self, id: BodyPartID) -> Result<Option<BodyPart<'a>>, CMCError> {
        if id == BodyPartID::CURRENT {
            return Ok(Some(BodyPart::Current));
        }
        // Every number is read before the part is decoded, for one that is there again.
        let found = &mut false;
        let control = place_of(self.controls, id, found)?;
        let request = match self.requests {
            Some(requests) => place_of(requests, id, found)?.map(|place| (place, requests)),
            None => None,
        };
        let content_info = place_of(self.content_infos, id, found)?;
        let other_msg = place_of(self.other_msgs, id, found)?;
        Ok(if let Some(place) = control {
            place.read(self.controls)?.map(BodyPart::Control)
        } else if let Some((place, requests)) = request {
            place.read(requests)?.map(BodyPart::Request)
        } else if let Some(place) = content_info {
            place.read(self.content_infos)?.map(BodyPart::ContentInfo)
        } else if let Some(place) = other_msg {
            place.read(self.other_msgs)?.map(BodyPart::OtherMsg)
        } else {
            None
        })
    }

    /// The part that the next number of `path` names, if what it names can be the next step of
    /// what is left of the path.
    pub(in crate::cmc) fn resolve(
        &self,
        path: &mut SequenceOfIter<'_, BodyPartID>,
    ) -> Result<Option<BodyPart<'a>>, CMCError> {
        let Some(id) = path.next().transpose()? else { return Ok(None) };
        let ends = path.clone().next().is_none();
        Ok(self.find(id)?.filter(|part| ends || matches!(part, BodyPart::ContentInfo(_))))
    }

    /// Checks that every part has a number.
    pub(in crate::cmc) fn check_range(&self) -> Result<(), CMCError> {
        let mut sequences = self.sequences().into_iter().flatten();
        sequences.try_for_each(|sequence| sequence.for_each_number(&mut |_| Ok(())))
    }

    /// Checks that every part has a number, that none is 0 and that no two are the same, in
    /// two passes over the sequences whose numbers ascend and three over the others.
    pub(in crate::cmc) fn check_numbers(&self) -> Result<(), CMCError> {
        let (mut unordered, mut left) = (self.sequences(), 0usize);
        for sequence in &mut unordered {
            if let Some(members) = *sequence {
                match members.ascends()? {
                    true => *sequence = None,
                    false => left = left.saturating_add(members.count()),
                }
            }
        }
        match left {
            0 => self.merge_with(unordered, &mut || Ok(None)),
            1..=MAX_UNORDERED => self.check_unordered(unordered, left),
            _ => Err(CMCError::TooManyBodyParts),
        }
    }

    /// Apart, for the window on its stack.
    #[inline(never)]
    fn check_unordered(
        &self,
        sequences: [Option<&dyn Members>; 4],
        left: usize,
    ) -> Result<(), CMCError> {
        let window = [BodyPartID::CURRENT; WINDOW];
        let mut sorted = Sorted { sequences, left, window, len: 0, given: 0 };
        self.merge_with(sequences, &mut || sorted.next())
    }

    /// Merges the numbers of the sequences that are not in `unordered` with `sorted`, which
    /// gives those of the others.
    fn merge_with(
        &self,
        unordered: [Option<&dyn Members>; 4],
        sorted: Source<'_>,
    ) -> Result<(), CMCError> {
        let [controls, requests, content_infos, other_msgs] = unordered.map(|u| u.is_none());
        let none = SequenceOf::from_slice(&[]);
        let mut of_controls = numbers(self.controls);
        let mut of_requests = numbers(self.requests.unwrap_or(&none));
        let mut of_content_infos = numbers(self.content_infos);
        let mut of_other_msgs = numbers(self.other_msgs);
        merge([
            &mut || if controls { of_controls() } else { Ok(None) },
            &mut || if requests { of_requests() } else { Ok(None) },
            &mut || if content_infos { of_content_infos() } else { Ok(None) },
            &mut || if other_msgs { of_other_msgs() } else { Ok(None) },
            sorted,
        ])
    }
}

#[cfg(test)]
pub(in crate::cmc) mod tests {
    //! How much of a message is read: a check that took too many passes would be right, and
    //! slow on a message made to be.

    extern crate alloc;
    extern crate std;

    use alloc::vec::Vec;
    use core::cell::Cell;

    use crate::asn1::Config;
    use crate::cmc::{BodyPartID, CMCError, PKIData};

    std::thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
    }

    /// For each member that something going over a sequence reads.
    pub(in crate::cmc) fn count_a_read() {
        READS.with(|reads| reads.set(reads.get() + 1));
    }

    /// The numbers `f` reads, the end of a sequence counting as one.
    fn reads_of<R>(f: impl FnOnce() -> R) -> (usize, R) {
        READS.with(|reads| reads.set(0));
        let result = f();
        (READS.with(Cell::get), result)
    }

    /// A request of these controls, with lengths that are not given.
    fn of_controls(ids: impl Iterator<Item = u32>) -> Vec<u8> {
        let mut ber = Vec::from([0x30, 0x80, 0x30, 0x80]);
        for id in ids {
            ber.extend([0x30, 0x80, 0x02, 0x05, 0x00]);
            ber.extend(id.to_be_bytes());
            ber.extend([0x06, 0x01, 0x2A, 0x31, 0x80, 0, 0, 0, 0]);
        }
        ber.extend([0, 0, 0x30, 0, 0x30, 0, 0x30, 0, 0, 0]);
        ber
    }

    /// The numbers from here up are all five octets long.
    const TOP: u32 = 1 << 31;

    fn read(ber: &[u8]) -> Result<PKIData<'_>, CMCError> {
        PKIData::from_ber_with(ber, &Config::BER)
    }

    /// At most three reads of a part to check the numbers, and what the ends of the sequences
    /// and of the passes count for.
    #[test]
    fn the_numbers_are_checked_in_three_passes_at_most() {
        const ENDS: usize = 24;
        for (count, descending, passes) in
            [(40_000, false, 2), (4096, true, 3), (4097, true, 1), (40_000, true, 1)]
        {
            let id = |i| if descending { TOP + count - i } else { TOP + i };
            let ber = of_controls((0..count).map(id));
            let parts = count as usize;
            let (reads, result) = reads_of(|| read(&ber));
            assert!(reads <= passes * parts + ENDS, "{count} {descending}: {reads}");
            assert_eq!(result.is_ok(), passes > 1);

            let (reads, request) =
                reads_of(|| PKIData::from_ber_allow_any_body_part_id(&ber, &Config::BER).unwrap());
            assert!(reads <= parts + ENDS, "{count} {descending}: {reads}");
            let (reads, found) = reads_of(|| request.find(BodyPartID(TOP + 1)));
            assert!(found.unwrap().is_some());
            assert!(reads <= parts + ENDS, "{count} {descending}: {reads}");

            // Written once, whatever the encoder asks for first.
            let (reads, written) = reads_of(|| request.encode_out(&mut []));
            assert!(written.is_err());
            assert!(reads <= passes * parts + ENDS, "{count} {descending}: {reads}");
        }
    }

    /// The server chooses how many statuses there are and what they name: the outcome of every
    /// request takes one pass over them, whatever that is, and that of one no more.
    #[test]
    fn the_outcomes_of_all_the_requests_are_read_in_one_pass() {
        use crate::cmc::{CMCStatus, PKIResponse};
        const COUNT: u32 = 12_000;
        /// The type of an Extended CMC Status Info control.
        const STATUS: &[u8] = &[6, 8, 0x2B, 6, 1, 5, 5, 7, 7, 25];

        let number = |id: u32| [&[2, 5, 0][..], &id.to_be_bytes()].concat();
        let requests: Vec<_> = (0..COUNT).map(|i| BodyPartID(TOP + i)).collect();
        // Each status is about one request, or about a part that is none and so about all.
        for (about_all, status, expected) in [
            (false, 2, CMCStatus::FAILED),
            (true, 2, CMCStatus::FAILED),
            (true, 3, CMCStatus::PENDING),
        ] {
            let controls = (0..COUNT).flat_map(|i| {
                let named = number(if about_all { TOP + COUNT } else { TOP + i });
                let info = der(0x30, &[&[2, 1, status], &der(0x30, &[&named])]);
                der(0x30, &[&number(TOP + i), STATUS, &der(0x31, &[&info])])
            });
            let controls = der(0x30, &[&controls.collect::<Vec<_>>()]);
            let response = der(0x30, &[&controls, &[0x30, 0, 0x30, 0]]);
            let response = PKIResponse::from_ber_with(&response, &Config::BER).unwrap();

            let count = COUNT as usize;
            let mut found = Vec::new();
            found.resize(count, None);
            let (reads, result) =
                reads_of(|| response.unsuccessful_statuses_out(&requests, &mut found));
            assert_eq!(result, Ok(()));
            assert!(found.iter().all(|f| f.as_ref().is_some_and(|f| f.cmc_status == expected)));
            // The status, the part it names, and the request that it counts against.
            assert!(reads <= 3 * count, "{about_all}: {reads}");

            let (reads, one) =
                reads_of(|| response.unsuccessful_status_of(requests[count - 1], &requests));
            assert!(one.unwrap().is_some());
            assert!(reads <= 2 * count, "{about_all}: {reads}");
        }
    }

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let contents = parts.concat();
        let len = u32::try_from(contents.len()).unwrap();
        [&[tag, 0x84][..], &len.to_be_bytes(), &contents].concat()
    }

    /// Whoever sends a message chooses how many requests and answers it has, and in what order: to
    /// challenge and to verify them all takes a few passes, whatever their number, and a fixed
    /// number of reads beyond that for what is out of order.
    #[cfg(feature = "mac")]
    #[test]
    fn many_answers_are_verified_in_a_few_passes() {
        use bouncycastle_core::key_material::{KeyMaterial, KeyType};
        use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
        use bouncycastle_digest::hmac::HMACKey;
        use bouncycastle_digest::sha2::SHA256;

        use crate::cmc::{PopAnswers, PopChallenge, ProofHash};

        /// An X25519 request for the empty name, without a signature.
        const P10: &str = concat!(
            "304630330201003000302a300506032b656e032100",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "a000300c06082b060105050706020500030100",
        );
        /// The type of a DecryptedPOP control, and HMAC with SHA-256.
        const DECRYPTED_POP: &[u8] = &[6, 8, 0x2B, 6, 1, 5, 5, 7, 7, 10];
        const HMAC: &[u8] = &[0x30, 12, 6, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 9, 5, 0];

        let p10 = bouncycastle_core::hex::decode(P10).unwrap();
        let number = |id: u32| [&[2, 5, 0][..], &id.to_be_bytes()].concat();
        let key = |octets: &[u8]| {
            let key = KeyMaterial::<32>::from_bytes_as_type(octets, KeyType::MACKey).unwrap();
            HMACKey::<SHA256>::from_key_material(&key).unwrap()
        };
        let server = key(&[7; 32]);
        for (count, reversed, verified) in [
            (1000u32, false, true),
            (12_000, false, true),
            (350, true, true),
            (1000, true, false),
            (4097, true, false),
        ] {
            let requests = (0..count).flat_map(|i| der(0xA0, &[&number(TOP + i), &p10]));
            let requests = der(0x30, &[&requests.collect::<Vec<_>>()]);
            let message = |controls: &[u8]| {
                der(0x30, &[&der(0x30, &[controls]), &requests, &[0x30, 0, 0x30, 0]])
            };
            let first = message(&[]);
            let first = read(&first).unwrap();
            let (reads, asked) = reads_of(|| {
                let asked = first.requests_as_received().unwrap();
                asked.inspect(|_| count_a_read()).map(|(_, request)| request).collect::<Vec<_>>()
            });
            assert_eq!((reads, asked.len()), (count as usize, count as usize));
            let challenges: Vec<_> = asked
                .iter()
                .map(|request| PopChallenge::derived(request, ProofHash::SHA256, &server).unwrap())
                .collect();
            let mut answers: Vec<_> = (TOP..)
                .zip(&challenges)
                .map(|(id, challenge)| {
                    let mut proof = [0; 32];
                    key(challenge.value()).mac_out(challenge.request().raw, &mut proof);
                    der(0x30, &[&number(id), HMAC, &[4, 32], &proof])
                })
                .collect();
            if reversed {
                answers.reverse();
            }
            let controls = (TOP + count..).zip(&answers).flat_map(|(id, answer)| {
                der(0x30, &[&number(id), DECRYPTED_POP, &der(0x31, &[answer])])
            });
            let second = message(&controls.collect::<Vec<_>>());
            let second = read(&second).unwrap();
            let (reads, result) = reads_of(|| {
                let mut answers = PopAnswers::read(&second)?;
                challenges.iter().try_for_each(|one| answers.verify(one).map(drop))
            });
            let expected = if verified { Ok(()) } else { Err(CMCError::TooManyBodyParts) };
            assert_eq!(result, expected, "{count} {reversed}");
            // More than 4096 out of order are refused before any is looked for.
            assert_eq!(PopAnswers::read(&second).is_ok(), !reversed || count <= 4096);
            // Each read is of 64 octets or more.
            let searched = if reversed { 1 << 18 } else { 0 };
            assert!(reads <= 10 * count as usize + searched + 10, "{count} {reversed}: {reads}");
        }
    }

    /// What is read in vain is counted by its length: a few answers out of order would otherwise
    /// have one long control gone over again for each.
    #[cfg(feature = "mac")]
    #[test]
    fn a_long_member_is_searched_a_limited_number_of_times() {
        const LONG: usize = 1 << 20;
        let long = der(0x30, &[&[2, 1, 1, 6, 1, 0x2A], &der(0x31, &[&der(4, &[&[0; LONG]])])]);
        let short = [0x30, 8, 2, 1, 2, 6, 1, 0x2A, 0x31, 0];
        let message = der(0x30, &[&der(0x30, &[&long, &short]), &[0x30, 0, 0x30, 0, 0x30, 0]]);
        let message = read(&message).unwrap();
        let mut search = super::Search::new(&message.control_sequence).unwrap();
        let mut left = 10 * LONG as u64;
        let mut find = |id| {
            search.find(&mut left, &mut |reader| {
                let control = reader.read::<crate::cmc::TaggedAttribute<'_>>()?;
                Ok((control.body_part_id == BodyPartID(id)).then_some(()))
            })
        };
        // To the second of the two and round to itself, past the long one each time but the first.
        for _ in 0..9 {
            assert_eq!(find(2), Ok(Some(())));
        }
        assert_eq!(find(2), Err(CMCError::TooManyBodyParts));
        // And no more is read for what is asked after that.
        let (reads, result) = reads_of(|| find(2));
        assert_eq!((reads, result), (0, Err(CMCError::TooManyBodyParts)));
    }

    /// A repeated number is named by the pass that finds it.
    #[test]
    fn a_repeated_number_takes_no_more_passes() {
        for count in [4095u32, 4096] {
            let ids = (1..count).rev().map(|i| TOP + i).chain([TOP + count - 1]);
            let ber = of_controls(ids);
            let (reads, result) = reads_of(|| read(&ber));
            let repeated = CMCError::RepeatedBodyPartID(BodyPartID(TOP + count - 1));
            assert_eq!(result.unwrap_err(), repeated);
            assert!(reads <= 3 * count as usize + 24, "{count}: {reads}");
        }
    }
}
