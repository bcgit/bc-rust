//! Hash values and the nodes of a hash tree, RFC 4998 Section 4.

use crate::any_digest::AnyDigest;
use crate::asn1::{
    Config, DerFormWork, Error as Asn1Error, OID, OctetString, der_form_len_within, is_der_form,
    write_der_form_within,
};
use crate::operator::MAX_DIGEST_LEN;

use crate::ers::error::ERSError;
use crate::ers::record::PartialHashtree;

/// What can be shown to have existed: a data unit that is archived, given as its octets.
///
/// Byte slices, arrays and `Vec<u8>` are data objects. An object kept elsewhere (a file)
/// implements this by handing over what it reads. Verification reads it once for each
/// chain of the record, and a hash-tree renewal once more.
pub trait DataObject {
    /// Gives the object's octets to `each`, in order, in pieces of any length.
    ///
    /// # Errors
    /// [`ERSError::DataObjectUnreadable`] if the object cannot be read.
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError>;
}

impl DataObject for [u8] {
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError> {
        each(self);
        Ok(())
    }
}

impl<const N: usize> DataObject for [u8; N] {
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError> {
        each(self);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl DataObject for alloc::vec::Vec<u8> {
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError> {
        each(self);
        Ok(())
    }
}

impl<T: DataObject + ?Sized> DataObject for &T {
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError> {
        (**self).for_each_piece(each)
    }
}

/// One hash value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ers) struct HashValue {
    len: usize,
    bytes: [u8; MAX_DIGEST_LEN],
}

impl HashValue {
    pub(in crate::ers) fn from_slice(value: &[u8]) -> Result<Self, ERSError> {
        let mut bytes = [0u8; MAX_DIGEST_LEN];
        bytes.get_mut(..value.len()).ok_or(ERSError::HashValueLength)?.copy_from_slice(value);
        Ok(HashValue { len: value.len(), bytes })
    }

    pub(in crate::ers) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// A computation of the hash `algorithm` names. `id-shake256-len` is not one here: its
/// length is a parameter, which an evidence record's identifier is not read for.
pub(in crate::ers) fn start(algorithm: &OID<'_>) -> Result<AnyDigest, ERSError> {
    if *algorithm == crate::operator::oid::ID_SHAKE256_LEN {
        return Err(ERSError::UnsupportedDigestAlgorithm);
    }
    AnyDigest::new(algorithm).ok_or(ERSError::UnsupportedDigestAlgorithm)
}

pub(in crate::ers) fn finish(digest: &AnyDigest) -> HashValue {
    let mut bytes = [0u8; MAX_DIGEST_LEN];
    let len = digest.digest_out(&mut bytes);
    HashValue { len, bytes }
}

/// The hash of `pieces`, one after another.
pub(in crate::ers) fn hash(algorithm: &OID<'_>, pieces: &[&[u8]]) -> Result<HashValue, ERSError> {
    let mut digest = start(algorithm)?;
    pieces.iter().for_each(|piece| digest.do_update(piece));
    Ok(finish(&digest))
}

/// Gives `digest` the DER form of `encoding`, one value as it was read: what is hashed of
/// a part of a record is its DER encoding, whatever encoding the record came in.
///
/// Each call is out of `work`: the octets of `encoding`, and the DER form's of one that is
/// not DER.
///
/// A digest this fails for has been given a part of the form, and is not to be used.
pub(in crate::ers) fn update_der_form(
    digest: &mut AnyDigest,
    encoding: &[u8],
    work: &DerFormWork,
) -> Result<(), ERSError> {
    work.spend_octets(encoding.len())?;
    if is_der_form(encoding, &Config::BER) {
        digest.do_update(encoding);
        return Ok(());
    }
    Ok(write_der_form_within(encoding, &Config::BER, work, &mut |piece| digest.do_update(piece))?)
}

/// The length of what [`update_der_form`] gives a digest.
pub(in crate::ers) fn der_form_len(encoding: &[u8], work: &DerFormWork) -> Result<u64, ERSError> {
    work.spend_octets(encoding.len())?;
    if is_der_form(encoding, &Config::BER) {
        return Ok(encoding.len() as u64);
    }
    Ok(der_form_len_within(encoding, &Config::BER, work)?)
}

/// The hash of the DER form of `encoding`.
pub(in crate::ers) fn hash_der_form(
    algorithm: &OID<'_>,
    encoding: &[u8],
    work: &DerFormWork,
) -> Result<HashValue, ERSError> {
    let mut digest = start(algorithm)?;
    update_der_form(&mut digest, encoding, work)?;
    Ok(finish(&digest))
}

/// The hash value a data object has in a chain's first archive time-stamp: `h = H(d)` in
/// the first chain, and in a chain a hash-tree renewal began, with `previous_chains` the
/// hash `ha` of the chains before it, `h' = H(h + ha)` (RFC 4998 Section 5.2, step 4;
/// Figure 4's "binary sorted" is not what the step says).
pub(in crate::ers) fn data_object_hash<D: DataObject + ?Sized>(
    algorithm: &OID<'_>,
    object: &D,
    previous_chains: Option<&HashValue>,
) -> Result<HashValue, ERSError> {
    let mut digest = start(algorithm)?;
    object.for_each_piece(&mut |piece| digest.do_update(piece))?;
    let h = finish(&digest);
    match previous_chains {
        Some(ha) => hash(algorithm, &[h.as_bytes(), ha.as_bytes()]),
        None => Ok(h),
    }
}

fn octets<'v>(value: Result<OctetString<'v>, Asn1Error>) -> Result<&'v [u8], Asn1Error> {
    value.map(|value| value.as_bytes())
}

/// Whether `value` is one of `list`'s hash values.
pub(in crate::ers) fn contains(list: &PartialHashtree<'_>, value: &[u8]) -> Result<bool, ERSError> {
    for candidate in list.iter().map(octets) {
        if candidate? == value {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The most hash values a list may hold for a build without `alloc` to verify it, where
/// the values are put in order by a search that is quadratic in their number. A tree's
/// lists hold a few values; only the first list of a large data object group is longer.
/// With `alloc` there is no limit.
pub const MAX_HASH_LIST_LEN: usize = 256;

/// The hash value of the node over `list`, with `joined`, the node below that the list
/// leaves out ("The father nodes themselves are not saved in the hash lists"), among its
/// values: "Concatenate the hash values of the actual list (partialHashtree) of hash
/// values in binary ascending order and calculate the hash value h' with algorithm H"
/// (RFC 4998 Section 4.3, step 3).
///
/// A list of one value with nothing joined, which only a first list can be, is that value:
/// the reading of RFC 6283 Section 3.1.1 ("when the first `<Sequence>` element has only one
/// `<DigestValue>` element, then its binary value is added to the next list") and of other
/// implementations, on which RFC 4998 is silent.
///
/// Every value has to be of the digest's length, "the complete output from the hash
/// algorithm" (Section 4.2, step 3). With `alloc` the values are sorted; without, they are
/// taken in order by repeated search, quadratic in the list's length, which is why a list
/// is then held to [`MAX_HASH_LIST_LEN`].
pub(in crate::ers) fn node_hash(
    algorithm: &OID<'_>,
    list: &PartialHashtree<'_>,
    joined: Option<&HashValue>,
) -> Result<HashValue, ERSError> {
    if list.is_empty() {
        return Err(ERSError::EmptyHashtree);
    }
    let mut digest = start(algorithm)?;
    let digest_len = finish(&digest).as_bytes().len();
    for value in list.iter().map(octets) {
        if value?.len() != digest_len {
            return Err(ERSError::HashValueLength);
        }
    }
    let values = || list.iter().map(octets).chain(joined.map(|joined| Ok(joined.as_bytes())));
    if list.len() == 1 && joined.is_none() {
        let only = values().next().ok_or(ERSError::EmptyHashtree)??;
        return HashValue::from_slice(only);
    }
    #[cfg(feature = "alloc")]
    {
        let mut sorted = values().collect::<Result<alloc::vec::Vec<&[u8]>, Asn1Error>>()?;
        sorted.sort_unstable();
        sorted.iter().for_each(|value| digest.do_update(value));
    }
    #[cfg(not(feature = "alloc"))]
    {
        if list.len() > MAX_HASH_LIST_LEN {
            return Err(ERSError::HashListTooLong);
        }
        // Each pass takes the least value after the last one taken; equal values are
        // told apart by their place in the list.
        let mut last: Option<(&[u8], usize)> = None;
        loop {
            let mut next: Option<(&[u8], usize)> = None;
            for (index, value) in values().enumerate() {
                let candidate = (value?, index);
                if last.is_none_or(|last| candidate > last)
                    && next.is_none_or(|next| candidate < next)
                {
                    next = Some(candidate);
                }
            }
            let Some(next) = next else { break };
            digest.do_update(next.0);
            last = Some(next);
        }
    }
    Ok(finish(&digest))
}
