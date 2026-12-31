//! Wrapper and open types.

use crate::asn1::codec::{Header, Identifier, Length};
use crate::asn1::der_form::require_der_form;
use crate::asn1::util::{head, saturating_to_u64, tail};
use crate::asn1::{
    Class, Decode, DecodeValue, Encode, EncodeValue, Error, ErrorKind, FixedTag, MatchTag, OID,
    Rules, SliceReader, Tag, Tolerance, Writer, header_len,
};

/// One raw TLV: the decoded form of open types such as AlgorithmIdentifier parameters,
/// extension values and attribute values.
///
/// Encoding writes the identifier, the minimal definite length of the contents, and the
/// contents.
///
/// Equal when the encodings are equal.
#[derive(Clone, Debug)]
pub struct Any<'a> {
    header: Header<'a>,
    raw: &'a [u8],
}

impl PartialEq for Any<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Any<'_> {}

impl<'a> Any<'a> {
    pub(in crate::asn1) fn new(header: Header<'a>, raw: &'a [u8]) -> Self {
        Any { header, raw }
    }

    /// An `Any` holding the one DER-encoded TLV in `der`.
    ///
    /// # Errors
    ///
    /// Any error decoding one value under [`Config::DER`](crate::asn1::Config::DER), and
    /// [`ErrorKind::TrailingData`] if bytes follow it.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        crate::asn1::decode_from_slice(der, &crate::asn1::Config::DER)
    }

    /// The tag.
    pub const fn tag(&self) -> Tag {
        self.header.tag()
    }

    /// Whether the encoding is constructed.
    pub const fn constructed(&self) -> bool {
        self.header.constructed()
    }

    /// The contents, without header or end-of-contents octets.
    pub fn contents(&self) -> &'a [u8] {
        // The contents follow the header; an indefinite length also ends in the two
        // end-of-contents octets, which aren't part of them.
        let body = tail(self.raw, self.header.raw().len());
        match self.header.length() {
            Length::Definite(_) => body,
            Length::Indefinite => head(body, body.len().saturating_sub(2)),
        }
    }

    /// The whole encoding: header plus contents.
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The header.
    pub const fn header(&self) -> &Header<'a> {
        &self.header
    }

    /// A reader over the contents, with the given configuration.
    pub fn contents_reader(&self, config: &crate::asn1::Config) -> SliceReader<'a> {
        SliceReader::with_base(self.contents(), self.header.content_offset(), config)
    }

    /// Decodes this TLV as a `T`, with offsets in the input the `Any` came from.
    ///
    /// # Errors
    ///
    /// Whatever `T`'s decoder reports, including [`ErrorKind::UnexpectedTag`] when `T` doesn't
    /// accept this value's tag.
    pub fn decode_as<T: Decode<'a>>(&self, config: &crate::asn1::Config) -> Result<T, Error> {
        let mut reader = SliceReader::with_base(self.raw, self.header.offset(), config);
        let value = reader.read::<T>()?;
        reader.finish()?;
        Ok(value)
    }
}

impl<'a> Decode<'a> for Any<'a> {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        r.read_any()
    }
}

impl MatchTag for Any<'_> {
    fn matches_tag(_tag: Tag) -> bool {
        true
    }
}

impl Encode for Any<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        let len = self.contents().len();
        Ok(header_len(self.tag(), self.constructed(), len).saturating_add(len))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let contents = self.contents();
        w.write_header(self.header.id(), saturating_to_u64(contents.len()))?;
        w.write_bytes(contents)
    }
}

/// Implements the tagging traits for an EXPLICIT wrapper whose tag is `$tag`.
macro_rules! explicit_impls {
    ($name:ident [$($param:tt)*] [$($arg:tt)*] $tag:expr) => {
        impl<$($param)*, T> FixedTag for $name<$($arg)*, T> {
            const TAG: Tag = $tag;
            const CONSTRUCTED: bool = true;
        }

        impl<'a, $($param)*, T: Decode<'a>> DecodeValue<'a> for $name<$($arg)*, T> {
            fn decode_value(
                header: &Header<'a>,
                contents: &mut SliceReader<'a>,
            ) -> Result<Self, Error> {
                if !header.constructed() {
                    return Err(Error::new(ErrorKind::WrongUniversalForm, header.offset()));
                }
                contents.read::<T>().map($name)
            }
        }

        impl<$($param)*, T: Encode> EncodeValue for $name<$($arg)*, T> {
            fn value_len(&self) -> Result<usize, Error> {
                self.0.encoded_len()
            }

            fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
                self.0.encode(w)
            }
        }

        impl<$($param)*, T: Encode> $name<$($arg)*, T> {
            /// The encoded length of `inner` wrapped in this tag, without constructing the
            /// wrapper.
            pub fn encoded_len_of(inner: &T) -> Result<usize, Error> {
                let len = inner.encoded_len()?;
                Ok(header_len(Self::TAG, true, len).saturating_add(len))
            }

            /// Writes `inner` wrapped in this tag, without constructing the wrapper.
            pub fn encode_of(inner: &T, w: &mut Writer<'_>) -> Result<(), Error> {
                let len = saturating_to_u64(inner.encoded_len()?);
                w.write_header(Identifier { tag: Self::TAG, constructed: true }, len)?;
                inner.encode(w)
            }
        }
    };
}

/// Implements the tagging traits for an IMPLICIT wrapper whose tag is `$tag`.
macro_rules! implicit_impls {
    ($name:ident [$($param:tt)*] [$($arg:tt)*] $tag:expr) => {
        impl<$($param)*, T: FixedTag> FixedTag for $name<$($arg)*, T> {
            const TAG: Tag = $tag;
            const CONSTRUCTED: bool = T::CONSTRUCTED;
        }

        impl<'a, $($param)*, T: DecodeValue<'a>> DecodeValue<'a> for $name<$($arg)*, T> {
            fn decode_value(
                header: &Header<'a>,
                contents: &mut SliceReader<'a>,
            ) -> Result<Self, Error> {
                T::decode_value(header, contents).map($name)
            }
        }

        impl<$($param)*, T: EncodeValue> EncodeValue for $name<$($arg)*, T> {
            fn value_len(&self) -> Result<usize, Error> {
                self.0.value_len()
            }

            fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
                self.0.encode_value(w)
            }
        }

        impl<$($param)*, T: FixedTag + EncodeValue> $name<$($arg)*, T> {
            /// The encoded length of `inner` retagged with this tag, without constructing the
            /// wrapper.
            pub fn encoded_len_of(inner: &T) -> Result<usize, Error> {
                let len = inner.value_len()?;
                Ok(header_len(Self::TAG, T::CONSTRUCTED, len).saturating_add(len))
            }

            /// Writes `inner` retagged with this tag, without constructing the wrapper.
            pub fn encode_of(inner: &T, w: &mut Writer<'_>) -> Result<(), Error> {
                let id = Identifier { tag: Self::TAG, constructed: T::CONSTRUCTED };
                w.write_header(id, saturating_to_u64(inner.value_len()?))?;
                inner.encode_value(w)
            }
        }
    };
}

/// An EXPLICIT context-specific tag `[N]` around `T`.
///
/// [`ExplicitTagged`] is the same wrapper for any tag class.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Explicit<const N: u32, T>(pub T);

explicit_impls!(Explicit [const N: u32] [N] Tag { class: Class::ContextSpecific, number: N });

/// An IMPLICIT context-specific tag `[N]` replacing `T`'s tag.
///
/// `T` must be a type with contents of its own: a CHOICE or [`Any`] can't be tagged
/// implicitly, and trying to is a compile error. [`ImplicitTagged`] is the same wrapper for
/// any tag class.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Implicit<const N: u32, T>(pub T);

implicit_impls!(Implicit [const N: u32] [N] Tag { class: Class::ContextSpecific, number: N });

/// An EXPLICIT tag of class `CLASS` ([`Class::code`]: 1, 2 or 3) and number `N` around `T`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExplicitTagged<const CLASS: u8, const N: u32, T>(pub T);

explicit_impls!(ExplicitTagged [const CLASS: u8, const N: u32] [CLASS, N] Tag { class: Class::tagging(CLASS), number: N });

/// An IMPLICIT tag of class `CLASS` ([`Class::code`]: 1, 2 or 3) and number `N` replacing
/// `T`'s tag.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ImplicitTagged<const CLASS: u8, const N: u32, T>(pub T);

implicit_impls!(ImplicitTagged [const CLASS: u8, const N: u32] [CLASS, N] Tag { class: Class::tagging(CLASS), number: N });

/// A decoded value together with the exact bytes it was decoded from, for anything signed or
/// hashed.
///
/// Under DER the whole encoding is held to the DER form, as [`is_der_form`] has it, when it
/// is decoded, and not only the parts that are read as their types then: a member of a
/// SEQUENCE OF or SET OF in it, or an `Any`, with a length that is not minimal or not
/// definite, a string in segments, a BOOLEAN that is true in an octet other than `FF` or a
/// SET out of order is refused. A signature is verified over the DER form of what was
/// read, so what is read under DER is what was signed. The order of a SET is left to the
/// types where the configuration has [`Tolerance::UnsortedSetOf`]. The contents of an
/// OCTET STRING, as an extension's value is, are no part of the form and are checked when
/// they are read as their type, as are a component encoded at its DEFAULT and a BOOLEAN,
/// a string or a SET under an IMPLICIT tag, which its encoding does not show for what it
/// is. In an encoding nested more than 32 deep, the lengths and strings are checked as far
/// as the first value that is too deep, and the BOOLEANs and SETs not at all; its DER form
/// is not written, so a signature over it verifies only with a provider that accepts the
/// encoding as it was read.
///
/// [`is_der_form`]: crate::asn1::is_der_form
/// [`Tolerance::UnsortedSetOf`]: crate::asn1::Tolerance::UnsortedSetOf
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WithRaw<'a, T> {
    /// The decoded value.
    pub value: T,
    /// Its exact encoding.
    pub raw: &'a [u8],
}

impl<'a, T: Decode<'a>> Decode<'a> for WithRaw<'a, T> {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        let at = r.offset();
        let (raw, value) = r.read_with_raw(|r| r.read::<T>())?;
        if r.rules() == Rules::DER {
            let ordered = !r.config().tolerances().contains(Tolerance::UnsortedSetOf);
            require_der_form(raw, at, r.config(), ordered)?;
        }
        Ok(WithRaw { value, raw })
    }
}

impl<T: FixedTag> FixedTag for WithRaw<'_, T> {
    const TAG: Tag = T::TAG;
    const CONSTRUCTED: bool = T::CONSTRUCTED;
}

impl<T: Encode> Encode for WithRaw<'_, T> {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.value.encoded_len()
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.value.encode(w)
    }
}

/// The unknown trailing components of an extensible SEQUENCE, as a lazy iterator of [`Any`].
///
/// Encoding writes every component back in turn.
#[derive(Clone, Debug)]
pub struct Unknown<'a> {
    reader: SliceReader<'a>,
}

impl<'a> Unknown<'a> {
    pub(in crate::asn1) fn new(reader: SliceReader<'a>) -> Self {
        Unknown { reader }
    }

    /// Whether there are no unknown components.
    pub fn is_empty(&self) -> bool {
        self.reader.is_empty()
    }

    /// The components, in order.
    pub fn iter(&self) -> UnknownIter<'a> {
        UnknownIter { reader: self.reader.clone() }
    }
}

/// Compares by encoding.
impl PartialEq for Unknown<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.reader.remaining() == other.reader.remaining()
    }
}

impl Eq for Unknown<'_> {}

impl<'a> IntoIterator for &Unknown<'a> {
    type Item = Result<Any<'a>, Error>;
    type IntoIter = UnknownIter<'a>;

    fn into_iter(self) -> UnknownIter<'a> {
        self.iter()
    }
}

/// Iterator over the components of an [`Unknown`].
#[derive(Clone, Debug)]
pub struct UnknownIter<'a> {
    reader: SliceReader<'a>,
}

impl<'a> Iterator for UnknownIter<'a> {
    type Item = Result<Any<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        let item = self.reader.read::<Any<'a>>();
        if item.is_err() {
            self.reader = SliceReader::new(&[], self.reader.config());
        }
        Some(item)
    }
}

impl Encode for Unknown<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.iter().try_fold(0usize, |sum, any| Ok(sum.saturating_add(any?.encoded_len()?)))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.iter().try_for_each(|any| any?.encode(w))
    }
}

/// A nested DER value of `T` inside an OCTET STRING, decoded under the same configuration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Containing<'a, T> {
    value: T,
    raw: &'a [u8],
}

impl<'a, T> Containing<'a, T> {
    /// Wraps an already-built value; `raw` is not used when encoding.
    pub const fn new(value: T, raw: &'a [u8]) -> Self {
        Containing { value, raw }
    }

    /// The decoded value.
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// The bytes of the nested encoding.
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }
}

impl<T> FixedTag for Containing<'_, T> {
    const TAG: Tag = Tag::OCTET_STRING;
    const CONSTRUCTED: bool = false;
}

impl<'a, T: Decode<'a>> DecodeValue<'a> for Containing<'a, T> {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        if header.constructed() {
            return Err(Error::new(ErrorKind::ConstructedNotAllowed, header.offset()));
        }
        let offset = contents.offset();
        let raw = contents.read_contents()?;
        let mut inner = SliceReader::with_base(raw, offset, contents.config());
        let value = inner.read::<T>()?;
        inner.finish()?;
        Ok(Containing { value, raw })
    }
}

impl<T: Encode> EncodeValue for Containing<'_, T> {
    fn value_len(&self) -> Result<usize, Error> {
        self.value.encoded_len()
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.value.encode(w)
    }
}

/// Maps an OID to a decoder for open-type parameters.
pub trait DefinedBySet: Sized {
    /// Decodes `value` as the type `id` defines; `Ok(None)` for an unknown OID, in which case
    /// the value stays available as [`Any`].
    fn decode_defined<'a>(id: &OID<'_>, value: Any<'a>) -> Result<Option<Self>, Error>;
}

/// The tags a type can start with, when they are known at compile time.
///
/// The derive uses this to reject ambiguous SEQUENCE, SET and CHOICE definitions at compile
/// time. An empty list means the tags are unknown, as for [`Any`].
pub trait StaticTags {
    /// The tags.
    const TAGS: TagList;
}

impl<T: FixedTag> StaticTags for T {
    const TAGS: TagList = TagList::single(T::TAG);
}

impl StaticTags for Any<'_> {
    const TAGS: TagList = TagList::EMPTY;
}

/// A fixed-capacity list of tags, built in `const` contexts.
#[derive(Clone, Debug)]
pub struct TagList {
    tags: [Tag; TagList::CAPACITY],
    len: usize,
}

impl TagList {
    /// The most tags a list holds.
    pub const CAPACITY: usize = 64;

    /// The empty list.
    pub const EMPTY: TagList = TagList { tags: [Tag::EOC; TagList::CAPACITY], len: 0 };

    /// The list holding only `tag`.
    #[allow(clippy::indexing_slicing)]
    pub const fn single(tag: Tag) -> Self {
        let mut list = Self::EMPTY;
        list.tags[0] = tag;
        list.len = 1;
        list
    }

    /// This list plus `tag`; `None` if the list already holds [`CAPACITY`](Self::CAPACITY)
    /// tags.
    #[allow(clippy::indexing_slicing)]
    pub const fn with(mut self, tag: Tag) -> Option<Self> {
        if self.len == Self::CAPACITY {
            return None;
        }
        self.tags[self.len] = tag;
        self.len += 1;
        Some(self)
    }

    /// This list followed by `other`; `None` if the result would exceed
    /// [`CAPACITY`](Self::CAPACITY) tags.
    pub const fn extend(mut self, other: &TagList) -> Option<Self> {
        let mut i = 0;
        while i < other.len {
            #[allow(clippy::indexing_slicing)]
            let Some(next) = self.with(other.tags[i]) else {
                return None;
            };
            self = next;
            i += 1;
        }
        Some(self)
    }

    /// The first tag, or the end-of-contents tag if the list is empty.
    #[allow(clippy::indexing_slicing)]
    pub const fn first(&self) -> Tag {
        if self.len == 0 { Tag::EOC } else { self.tags[0] }
    }

    /// The number of tags.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the list is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether `tag` is in the list.
    #[allow(clippy::indexing_slicing)]
    pub const fn contains(&self, tag: &Tag) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.tags[i].const_eq(tag) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether no tag appears in two of `lists`.
    #[allow(clippy::indexing_slicing)]
    pub const fn all_distinct(lists: &[&TagList]) -> bool {
        let mut a = 0;
        while a < lists.len() {
            let mut i = 0;
            while i < lists[a].len {
                let tag = lists[a].tags[i];
                let mut j = i + 1;
                while j < lists[a].len {
                    if lists[a].tags[j].const_eq(&tag) {
                        return false;
                    }
                    j += 1;
                }
                let mut b = a + 1;
                while b < lists.len() {
                    if lists[b].contains(&tag) {
                        return false;
                    }
                    b += 1;
                }
                i += 1;
            }
            a += 1;
        }
        true
    }
}

/// Collects the present components of a SET and yields them in DER order: ascending by tag.
///
/// Used by `#[derive(Asn1)]` for SET types; rarely needed directly.
#[derive(Clone, Debug)]
pub struct SetOrder<const N: usize> {
    items: [(Tag, usize); N],
    len: usize,
}

impl<const N: usize> Default for SetOrder<N> {
    fn default() -> Self {
        SetOrder { items: [(Tag::EOC, 0); N], len: 0 }
    }
}

impl<const N: usize> SetOrder<N> {
    /// An empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that component `index` is present with `tag`.
    pub fn push(&mut self, tag: Tag, index: usize) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = (tag, index);
            self.len += 1;
        }
    }

    /// The recorded components, sorted by tag.
    pub fn sorted(&mut self) -> &[(Tag, usize)] {
        let used = self.items.get_mut(..self.len).unwrap_or_default();
        used.sort_unstable_by_key(|item| item.0);
        used
    }
}
