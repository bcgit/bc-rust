//! SEQUENCE OF, SET OF and DER set ordering.

use core::fmt;

use crate::asn1::codec::Header;
use crate::asn1::util::{insufficient, saturating_to_u64};
use crate::asn1::{
    Decode, DecodeValue, Deviations, Encode, EncodeValue, Error, ErrorKind, FixedTag,
    SizeConstrainable, SliceReader, Tag, Tolerance, Writer,
};

/// X.690 8.10.1 and 8.12.1: "The encoding of a sequence-of value shall be constructed", and
/// of a set-of value; 8.14.4 keeps that under an implicit tag.
fn constructed(header: &Header<'_>) -> Result<(), Error> {
    if header.constructed() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::WrongUniversalForm, header.offset()))
    }
}

fn count_elements<'a>(
    contents: &mut SliceReader<'a>,
    mut each: impl FnMut(&mut SliceReader<'a>, &'a [u8], u64) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut len = 0;
    while !contents.is_empty() {
        let at = contents.offset();
        let (raw, ()) = contents.read_with_raw(|r| r.read::<crate::asn1::Any<'a>>().map(drop))?;
        each(contents, raw, at)?;
        len += 1;
    }
    Ok(len)
}

/// The two forms a collection takes: the encoded elements a decode found, or a caller's slice.
enum Inner<'a, T> {
    Encoded { reader: SliceReader<'a>, len: usize },
    Items(&'a [T]),
}

impl<T> Clone for Inner<'_, T> {
    fn clone(&self) -> Self {
        match self {
            Inner::Encoded { reader, len } => Inner::Encoded { reader: reader.clone(), len: *len },
            Inner::Items(items) => Inner::Items(items),
        }
    }
}

/// The iterator's two forms.
enum IterInner<'a, T> {
    Encoded(SliceReader<'a>),
    Items(core::slice::Iter<'a, T>),
}

impl<T> Clone for IterInner<'_, T> {
    fn clone(&self) -> Self {
        match self {
            IterInner::Encoded(reader) => IterInner::Encoded(reader.clone()),
            IterInner::Items(items) => IterInner::Items(items.clone()),
        }
    }
}

/// The sum of the encoded lengths of `items`.
fn slice_value_len<T: Encode>(items: &[T]) -> Result<usize, Error> {
    items.iter().try_fold(0usize, |sum, item| Ok(sum.saturating_add(item.encoded_len()?)))
}

/// Writes `items` in order; with `ordered`, fails with [`ErrorKind::SetOfNotSorted`] unless
/// their encodings are in ascending order.
fn encode_slice<T: Encode>(w: &mut Writer<'_>, items: &[T], ordered: bool) -> Result<(), Error> {
    let mut items = items.iter();
    encode_elements(w, ordered, |w| match items.next() {
        Some(item) => item.encode(w).map(|()| true),
        None => Ok(false),
    })
}

/// Decodes every element left in `reader` and passes it to `each`.
fn for_each_decoded<'a, T: Decode<'a>>(
    reader: &SliceReader<'a>,
    mut each: impl FnMut(T) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut reader = reader.clone();
    while !reader.is_empty() {
        each(reader.read::<T>()?)?;
    }
    Ok(())
}

macro_rules! collection {
    ($name:ident, $iter:ident, $tag:expr, $ordered:expr, $doc:literal) => {
        #[doc = $doc]
        ///
        /// Decoding gives a lazy view of the encoded elements; [`from_slice`](Self::from_slice)
        /// wraps a slice of values. Both encode the same way and compare element by element.
        pub struct $name<'a, T> {
            inner: Inner<'a, T>,
        }

        impl<'a, T> $name<'a, T> {
            /// A collection over `items`, which are encoded in the given order.
            pub const fn from_slice(items: &'a [T]) -> Self {
                $name { inner: Inner::Items(items) }
            }

            /// The number of elements.
            pub const fn len(&self) -> usize {
                match &self.inner {
                    Inner::Encoded { len, .. } => *len,
                    Inner::Items(items) => items.len(),
                }
            }

            /// Whether there are no elements.
            pub const fn is_empty(&self) -> bool {
                self.len() == 0
            }
        }

        impl<'a, T: Decode<'a> + Clone> $name<'a, T> {
            /// The elements, decoded lazily or cloned from the slice.
            pub fn iter(&self) -> $iter<'a, T> {
                let inner = match &self.inner {
                    Inner::Encoded { reader, .. } => IterInner::Encoded(reader.clone()),
                    Inner::Items(items) => IterInner::Items(items.iter()),
                };
                $iter { inner }
            }
        }

        impl<'a, T: Decode<'a> + Clone> IntoIterator for &$name<'a, T> {
            type Item = Result<T, Error>;
            type IntoIter = $iter<'a, T>;

            fn into_iter(self) -> $iter<'a, T> {
                self.iter()
            }
        }

        impl<T> Clone for $name<'_, T> {
            fn clone(&self) -> Self {
                $name { inner: self.inner.clone() }
            }
        }

        impl<T: fmt::Debug> fmt::Debug for $name<'_, T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match &self.inner {
                    Inner::Encoded { reader, len } => f
                        .debug_struct(stringify!($name))
                        .field("len", len)
                        .field("encoded", &reader.remaining())
                        .finish(),
                    Inner::Items(items) => f.debug_tuple(stringify!($name)).field(items).finish(),
                }
            }
        }

        /// Iterator over the elements of the collection.
        pub struct $iter<'a, T> {
            inner: IterInner<'a, T>,
        }

        impl<T> Clone for $iter<'_, T> {
            fn clone(&self) -> Self {
                $iter { inner: self.inner.clone() }
            }
        }

        impl<T> fmt::Debug for $iter<'_, T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($iter)).finish_non_exhaustive()
            }
        }

        impl<'a, T> $iter<'a, T> {
            /// The tolerances used by the elements decoded so far; always none for a
            /// collection made with `from_slice`.
            pub fn deviations(&self) -> &Deviations {
                match &self.inner {
                    IterInner::Encoded(reader) => reader.deviations(),
                    IterInner::Items(_) => &Deviations::NONE,
                }
            }
        }

        impl<'a, T: Decode<'a> + Clone> Iterator for $iter<'a, T> {
            type Item = Result<T, Error>;

            fn next(&mut self) -> Option<Self::Item> {
                match &mut self.inner {
                    IterInner::Items(items) => items.next().cloned().map(Ok),
                    IterInner::Encoded(reader) => {
                        if reader.is_empty() {
                            return None;
                        }
                        let item = reader.read::<T>();
                        if item.is_err() {
                            *reader = SliceReader::new(&[], reader.config());
                        }
                        Some(item)
                    }
                }
            }
        }

        /// An element that fails to decode makes the collections unequal.
        impl<'a, T: Decode<'a> + Clone + PartialEq> PartialEq for $name<'a, T> {
            fn eq(&self, other: &Self) -> bool {
                self.len() == other.len()
                    && self.iter().zip(other.iter()).all(|p| matches!(p, (Ok(a), Ok(b)) if a == b))
            }
        }

        impl<'a, T: Decode<'a> + Clone + Eq> Eq for $name<'a, T> {}

        impl<T> FixedTag for $name<'_, T> {
            const TAG: Tag = $tag;
            const CONSTRUCTED: bool = true;
        }

        impl<T> SizeConstrainable for $name<'_, T> {
            fn constraint_size(&self) -> u64 {
                saturating_to_u64(self.len())
            }
        }

        impl<'a, T: Decode<'a> + Encode> EncodeValue for $name<'a, T> {
            fn value_len(&self) -> Result<usize, Error> {
                match &self.inner {
                    Inner::Items(items) => slice_value_len(items),
                    Inner::Encoded { reader, .. } => {
                        let mut sum = 0usize;
                        for_each_decoded(reader, |item: T| {
                            sum = sum.saturating_add(item.encoded_len()?);
                            Ok(())
                        })?;
                        Ok(sum)
                    }
                }
            }

            fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
                match &self.inner {
                    Inner::Items(items) => encode_slice(w, items, $ordered),
                    Inner::Encoded { reader, .. } => {
                        let mut reader = reader.clone();
                        encode_elements(w, $ordered, |w| {
                            if reader.is_empty() {
                                return Ok(false);
                            }
                            reader.read::<T>()?.encode(w).map(|()| true)
                        })
                    }
                }
            }
        }
    };
}

collection!(
    SequenceOf,
    SequenceOfIter,
    Tag::SEQUENCE,
    false,
    "A SEQUENCE OF.\n\nDecoding validates every element's TLV structure up front; iteration decodes each element as `T`, which is where the rules are held to inside it, but for an element of a value read as a [`WithRaw`](crate::asn1::WithRaw) under DER."
);
collection!(
    SetOf,
    SetOfIter,
    Tag::SET,
    true,
    "A SET OF.\n\nDecoding validates every element's TLV structure up front and, under DER, that the elements are in ascending order of their encodings ([`ErrorKind::SetOfNotSorted`] unless `Tolerance::UnsortedSetOf` is enabled for the field). It never sorts or re-encodes.\n\nEncoding fails with [`ErrorKind::SetOfNotSorted`] unless the elements are in DER order; see [`sort_der_set_of`]."
);

impl<'a, T> SequenceOf<'a, T> {
    /// A reader over the encoded elements, for a collection that was decoded.
    pub(crate) fn encoded(&self) -> Option<SliceReader<'a>> {
        match &self.inner {
            Inner::Encoded { reader, .. } => Some(reader.clone()),
            Inner::Items(_) => None,
        }
    }

    /// The octets of the encoded elements, for a collection that was decoded, and none
    /// for one that was built.
    #[cfg(any(
        feature = "ecdsa",
        feature = "lms",
        feature = "mldsa",
        feature = "rsa",
        feature = "slhdsa"
    ))]
    pub(crate) fn encoded_len(&self) -> usize {
        self.encoded().map_or(0, |reader| reader.remaining().len())
    }
}

impl<'a, T> SetOf<'a, T> {
    /// A reader over the encoded elements, for a collection that was decoded.
    pub(crate) fn encoded(&self) -> Option<SliceReader<'a>> {
        match &self.inner {
            Inner::Encoded { reader, .. } => Some(reader.clone()),
            Inner::Items(_) => None,
        }
    }
}

impl<'a, T: Decode<'a>> DecodeValue<'a> for SequenceOf<'a, T> {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        constructed(header)?;
        let reader = contents.clone();
        let len = count_elements(contents, |_, _, _| Ok(()))?;
        Ok(SequenceOf { inner: Inner::Encoded { reader, len } })
    }
}

impl<'a, T: Decode<'a>> DecodeValue<'a> for SetOf<'a, T> {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        constructed(header)?;
        let reader = contents.clone();
        let mut previous: Option<&'a [u8]> = None;
        let len = count_elements(contents, |contents, raw, at| {
            if contents.rules() == crate::asn1::Rules::DER && previous.is_some_and(|p| p > raw) {
                if !contents.tolerates(Tolerance::UnsortedSetOf) {
                    return Err(Error::new(ErrorKind::SetOfNotSorted, at));
                }
                contents.record_deviation(Tolerance::UnsortedSetOf);
            }
            previous = Some(raw);
            Ok(())
        })?;
        Ok(SetOf { inner: Inner::Encoded { reader, len } })
    }
}

/// Writes the elements `next` produces; with `ordered`, fails with
/// [`ErrorKind::SetOfNotSorted`] unless their encodings are in ascending order.
fn encode_elements(
    w: &mut Writer<'_>,
    ordered: bool,
    mut next: impl FnMut(&mut Writer<'_>) -> Result<bool, Error>,
) -> Result<(), Error> {
    let mut previous: Option<(usize, usize)> = None;
    loop {
        let start = w.position();
        if !next(w)? {
            return Ok(());
        }
        let end = w.position();
        if ordered {
            if let Some((p_start, p_end)) = previous {
                let written = w.written();
                if written.get(p_start..p_end) > written.get(start..end) {
                    return Err(Error::new(ErrorKind::SetOfNotSorted, saturating_to_u64(start)));
                }
            }
            previous = Some((start, end));
        }
    }
}

/// Sorts `items` into DER SET OF order, the ascending order of their encodings, without
/// allocating.
///
/// `scratch` must be large enough to hold the two largest encodings among `items` together.
///
/// # Errors
///
/// [`ErrorKind::InsufficientSize`] if `scratch` is too small (nothing is sorted), and
/// whatever an item's encoder reports.
pub fn sort_der_set_of<T: Encode>(items: &mut [T], scratch: &mut [u8]) -> Result<(), Error> {
    let mut largest = 0usize;
    for item in items.iter() {
        largest = largest.max(item.encoded_len()?);
    }
    let required = largest.saturating_mul(2);
    if scratch.len() < required {
        return Err(insufficient(required, 0));
    }
    let (first, second) = scratch.split_at_mut(largest);
    items.sort_unstable_by(|a, b| {
        let a = encode_into(a, first);
        let b = encode_into(b, second);
        a.cmp(b)
    });
    Ok(())
}

fn encode_into<'b, T: Encode>(item: &T, buf: &'b mut [u8]) -> &'b [u8] {
    match crate::asn1::encode_to_slice(item, buf) {
        Ok(encoded) => encoded,
        Err(_) => &[],
    }
}

#[cfg(feature = "alloc")]
mod alloc_impls {
    use alloc::vec::Vec;

    use super::*;

    impl<T> FixedTag for Vec<T> {
        const TAG: Tag = Tag::SEQUENCE;
        const CONSTRUCTED: bool = true;
    }

    impl<'a, T: Decode<'a>> DecodeValue<'a> for Vec<T> {
        fn decode_value(
            header: &Header<'a>,
            contents: &mut SliceReader<'a>,
        ) -> Result<Self, Error> {
            constructed(header)?;
            let mut items = Vec::new();
            while !contents.is_empty() {
                items.push(contents.read::<T>()?);
            }
            Ok(items)
        }
    }

    impl<T: Encode> EncodeValue for Vec<T> {
        fn value_len(&self) -> Result<usize, Error> {
            slice_value_len(self)
        }

        fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
            encode_slice(w, self, false)
        }
    }

    impl<T> SizeConstrainable for Vec<T> {
        fn constraint_size(&self) -> u64 {
            saturating_to_u64(self.len())
        }
    }
}

#[cfg(feature = "heapless")]
mod heapless_impls {
    use super::*;

    impl<T, const N: usize> FixedTag for heapless::Vec<T, N> {
        const TAG: Tag = Tag::SEQUENCE;
        const CONSTRUCTED: bool = true;
    }

    impl<'a, T: Decode<'a>, const N: usize> DecodeValue<'a> for heapless::Vec<T, N> {
        fn decode_value(
            header: &Header<'a>,
            contents: &mut SliceReader<'a>,
        ) -> Result<Self, Error> {
            constructed(header)?;
            let mut items = heapless::Vec::new();
            while !contents.is_empty() {
                let at = contents.offset();
                let item = contents.read::<T>()?;
                items.push(item).map_err(|_| Error::new(ErrorKind::CapacityExceeded, at))?;
            }
            Ok(items)
        }
    }

    impl<T: Encode, const N: usize> EncodeValue for heapless::Vec<T, N> {
        fn value_len(&self) -> Result<usize, Error> {
            slice_value_len(self)
        }

        fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
            encode_slice(w, self, false)
        }
    }

    impl<T, const N: usize> SizeConstrainable for heapless::Vec<T, N> {
        fn constraint_size(&self) -> u64 {
            saturating_to_u64(self.len())
        }
    }
}
