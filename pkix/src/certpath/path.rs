//! [`CertPath`].

use crate::x509::Certificate;

/// Where a path's certificates are.
#[derive(Clone, Debug)]
pub(in crate::certpath) enum Certs<'p, 'a> {
    /// The caller's.
    Slice(&'p [Certificate<'a>]),
    /// A builder's storage, every element of it filled.
    Built(&'p [Option<Certificate<'a>>]),
    /// A builder's, on the heap.
    #[cfg(feature = "alloc")]
    Owned(alloc::vec::Vec<Certificate<'a>>),
}

/// A certification path: the target certificate first, then the certificate of its issuer,
/// and so on to the one a trust anchor issued. The trust anchor is not part of it.
///
/// One made by [`new`](Self::new) is a claim, and [`is_validated`](Self::is_validated) says
/// so; the only paths that answer `true` are the ones
/// [`CertPathValidator`](crate::certpath::CertPathValidator) and
/// [`CertPathBuilder`](crate::certpath::CertPathBuilder) return.
#[derive(Clone, Debug)]
pub struct CertPath<'p, 'a> {
    certs: Certs<'p, 'a>,
    validated: bool,
}

impl<'p, 'a> CertPath<'p, 'a> {
    /// A path over `certificates`, the target first, not validated.
    pub const fn new(certificates: &'p [Certificate<'a>]) -> Self {
        Self::new_with_validated(Certs::Slice(certificates), false)
    }

    /// A path of `certificate` alone, for one that a trust anchor issued, not validated.
    pub const fn from_certificate(certificate: &'p Certificate<'a>) -> Self {
        Self::new(core::slice::from_ref(certificate))
    }

    /// A path that owns its certificates, the target first, not validated.
    #[cfg(feature = "alloc")]
    pub const fn from_vec(certificates: alloc::vec::Vec<Certificate<'a>>) -> Self {
        Self::new_with_validated(Certs::Owned(certificates), false)
    }

    /// A path over the certificates `ders` holds, each one DER, the target first, not
    /// validated.
    ///
    /// # Errors
    /// Those of [`Certificate::from_der`], for the first that does not decode.
    #[cfg(feature = "alloc")]
    pub fn from_ders(ders: &[&'a [u8]]) -> Result<Self, crate::PKIXError> {
        let mut certificates = alloc::vec::Vec::with_capacity(ders.len());
        for der in ders {
            certificates.push(Certificate::from_der(der)?);
        }
        Ok(Self::from_vec(certificates))
    }

    /// A path and whether it has been validated, which only this module may say.
    pub(in crate::certpath) const fn new_with_validated(
        certs: Certs<'p, 'a>,
        validated: bool,
    ) -> Self {
        CertPath { certs, validated }
    }

    /// The same certificates, borrowed from this path, as a validated path.
    pub(in crate::certpath) fn as_validated(&self) -> CertPath<'_, 'a> {
        let certs = match &self.certs {
            Certs::Slice(certs) => Certs::Slice(certs),
            Certs::Built(certs) => Certs::Built(certs),
            #[cfg(feature = "alloc")]
            Certs::Owned(certs) => Certs::Slice(certs),
        };
        CertPath::new_with_validated(certs, true)
    }

    /// Whether this path came out of a validation that succeeded: of the validator's, or
    /// of the builder's, which validates what it builds. It says nothing of the parameters
    /// that validation ran under, the date among them; those are in the result the path
    /// came with.
    pub const fn is_validated(&self) -> bool {
        self.validated
    }

    /// The number of certificates.
    pub fn len(&self) -> usize {
        match &self.certs {
            Certs::Slice(certs) => certs.len(),
            Certs::Built(certs) => certs.len(),
            #[cfg(feature = "alloc")]
            Certs::Owned(certs) => certs.len(),
        }
    }

    /// Whether the path has no certificates.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The certificate at `index`, the target being 0.
    pub fn get(&self, index: usize) -> Option<&Certificate<'a>> {
        match &self.certs {
            Certs::Slice(certs) => certs.get(index),
            Certs::Built(certs) => certs.get(index)?.as_ref(),
            #[cfg(feature = "alloc")]
            Certs::Owned(certs) => certs.get(index),
        }
    }

    /// The target certificate, the path's first.
    pub fn target(&self) -> Option<&Certificate<'a>> {
        self.get(0)
    }

    /// The certificates, the target first.
    pub fn certificates(&self) -> impl Iterator<Item = &Certificate<'a>> + '_ {
        (0..self.len()).filter_map(|index| self.get(index))
    }
}
