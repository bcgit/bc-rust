//! The `valid_policy_tree` of RFC 5280 Section 6.1.

use crate::PKIXError;
use crate::asn1::{OID, SequenceOf};
use crate::certpath::error::CertPathReason;
use crate::certpath::validator::Comparisons;
use crate::x509::oid::ANY_POLICY;
use crate::x509::{CertificatePolicies, PolicyMappings, PolicyQualifierInfo};

/// Whether every qualifier of `policies` is a CPS pointer or a user notice, the two this
/// profile defines.
///
/// # Errors
/// What the extension's decoding gives if a policy or one of those qualifiers is malformed.
pub(in crate::certpath) fn qualifiers_are_read(
    policies: &CertificatePolicies<'_>,
) -> Result<bool, PKIXError> {
    for policy in policies.iter() {
        for qualifier in policy?.qualifiers() {
            let qualifier = qualifier?;
            if qualifier.cps_uri()?.is_none() && qualifier.user_notice()?.is_none() {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// The nodes a [`PolicyTree`] holds. A path whose policies need more is refused
/// ([`CertPathReason::PolicyTreeTooLarge`]): certificates can be written so that the tree
/// doubles at every one of them.
pub const MAX_POLICY_NODES: usize = 64;

type Qualifiers<'a> = Option<SequenceOf<'a, PolicyQualifierInfo<'a>>>;

/// One node of a [`PolicyTree`]: Section 6.1.2 (a)'s `valid_policy` and `qualifier_set`.
///
/// The third component, the `expected_policy_set`, is not kept: it is the valid policy
/// itself unless the certificate at the node's depth maps that policy, and then it is read
/// from that certificate's policy mappings extension when the next certificate is
/// processed.
#[derive(Clone, Debug)]
pub struct PolicyNode<'a> {
    valid_policy: OID<'a>,
    qualifiers: Qualifiers<'a>,
    depth: usize,
    parent: usize,
    /// Whether the certificate at this depth maps `valid_policy` (Section 6.1.4 (b) (1)).
    mapped: bool,
}

impl<'a> PolicyNode<'a> {
    /// The policy that is valid for the path down to this node's depth.
    pub const fn valid_policy(&self) -> &OID<'a> {
        &self.valid_policy
    }

    /// The qualifiers the certificate at this depth gave the policy, as encoded.
    pub const fn qualifiers(&self) -> Option<&SequenceOf<'a, PolicyQualifierInfo<'a>>> {
        self.qualifiers.as_ref()
    }

    /// The number of certificates from the trust anchor to the one this node is for; the
    /// root is at depth 0, and the nodes for the target certificate at the path's length.
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// The position in [`PolicyTree::nodes`] of this node's parent; the root gives its own.
    pub const fn parent(&self) -> usize {
        self.parent
    }
}

/// The valid policy tree a validation ends with (Section 6.1.6), in at most
/// [`MAX_POLICY_NODES`] nodes held in place.
#[derive(Clone, Debug)]
pub struct PolicyTree<'a> {
    nodes: [Option<PolicyNode<'a>>; MAX_POLICY_NODES],
    len: usize,
}

impl<'a> PolicyTree<'a> {
    /// Section 6.1.2 (a): "a single node with valid_policy anyPolicy, an empty
    /// qualifier_set, and an expected_policy_set with the single value anyPolicy".
    fn new() -> Self {
        let mut tree = PolicyTree { nodes: [const { None }; MAX_POLICY_NODES], len: 0 };
        let root = PolicyNode {
            valid_policy: ANY_POLICY,
            qualifiers: None,
            depth: 0,
            parent: 0,
            mapped: false,
        };
        if let Some(slot) = tree.nodes.first_mut() {
            *slot = Some(root);
            tree.len = 1;
        }
        tree
    }

    /// The tree a validation starts from, made in `place`, whatever that held. Never
    /// inlined: a tree is made in the frame of the function that makes it and copied to
    /// where it goes, and that frame is to be one that has gone when the validation runs,
    /// not the validation's.
    #[inline(never)]
    pub(in crate::certpath) fn start_in(place: &mut Option<Self>) -> &mut Self {
        place.insert(Self::new())
    }

    /// The nodes, a parent before its children.
    pub fn nodes(&self) -> impl Iterator<Item = &PolicyNode<'a>> + '_ {
        self.nodes.iter().take(self.len).flatten()
    }

    /// The valid policies of the nodes at `depth`: at the path's length, the policies the
    /// target certificate is valid for, as its own certificate names them. Where policies
    /// were mapped along the path those are the subject domain's, and the policy of the
    /// initial set that one stands for is up the tree, at the depth before the mapping.
    pub fn policies_at(&self, depth: usize) -> impl Iterator<Item = &OID<'a>> + '_ {
        self.nodes().filter(move |node| node.depth == depth).map(PolicyNode::valid_policy)
    }

    fn node(&self, index: usize) -> Option<&PolicyNode<'a>> {
        self.nodes.get(index)?.as_ref()
    }

    /// The live nodes at `depth`, with their positions.
    fn at(&self, depth: usize) -> impl Iterator<Item = (usize, &PolicyNode<'a>)> + '_ {
        self.nodes
            .iter()
            .take(self.len)
            .enumerate()
            .filter_map(move |(i, node)| node.as_ref().filter(|n| n.depth == depth).map(|n| (i, n)))
    }

    fn has_child(&self, parent: usize, policy: Option<&OID<'_>>) -> bool {
        self.nodes.iter().take(self.len).enumerate().any(|(i, node)| {
            node.as_ref().is_some_and(|n| {
                i != parent && n.parent == parent && policy.is_none_or(|p| n.valid_policy == *p)
            })
        })
    }

    fn add(
        &mut self,
        parent: usize,
        valid_policy: OID<'a>,
        qualifiers: Qualifiers<'a>,
        depth: usize,
        mapped: bool,
    ) -> Result<(), CertPathReason> {
        let slot = self.nodes.get_mut(self.len).ok_or(CertPathReason::PolicyTreeTooLarge)?;
        *slot = Some(PolicyNode { valid_policy, qualifiers, depth, parent, mapped });
        self.len += 1;
        Ok(())
    }

    fn remove(&mut self, index: usize) {
        if let Some(slot) = self.nodes.get_mut(index) {
            *slot = None;
        }
    }

    /// Whether `policy` is in the expected policy set of the node at `index`, whose depth
    /// is that of the certificate `mappings` is from. Each mapping read is one of
    /// `comparisons`.
    fn expects(
        &self,
        index: usize,
        policy: &OID<'_>,
        mappings: Option<&PolicyMappings<'a>>,
        comparisons: &mut Comparisons,
    ) -> Result<bool, CertPathReason> {
        let Some(node) = self.node(index) else { return Ok(false) };
        if !node.mapped {
            return Ok(node.valid_policy == *policy);
        }
        for mapping in mappings.into_iter().flat_map(PolicyMappings::iter) {
            comparisons.spend(1)?;
            let expected = mapping.is_ok_and(|m| {
                m.issuer_domain_policy == node.valid_policy && m.subject_domain_policy == *policy
            });
            if expected {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Removes the nodes left without a parent, then, Section 6.1.3 (d) (3): "If there is
    /// a node in the valid_policy_tree of depth i-1 or less without any child nodes, delete
    /// that node. Repeat this step until there are no nodes of depth i-1 or less without
    /// children." Closes the gaps, and reports whether anything is left.
    fn prune(&mut self, depth: usize) -> bool {
        // A parent is before its children, so one pass removes every descendant.
        for i in 1..self.len {
            let orphan = self.node(i).is_some_and(|n| self.node(n.parent).is_none());
            if orphan {
                self.remove(i);
            }
        }
        for level in (0..depth).rev() {
            for i in 0..self.len {
                let childless =
                    self.node(i).is_some_and(|n| n.depth == level) && !self.has_child(i, None);
                if childless {
                    self.remove(i);
                }
            }
        }
        let mut moved = [0usize; MAX_POLICY_NODES];
        let mut kept = 0;
        for i in 0..self.len {
            let Some(mut node) = self.nodes.get_mut(i).and_then(Option::take) else { continue };
            node.parent = moved.get(node.parent).copied().unwrap_or(0);
            if let Some(to) = moved.get_mut(i) {
                *to = kept;
            }
            if let Some(slot) = self.nodes.get_mut(kept) {
                *slot = Some(node);
            }
            kept += 1;
        }
        self.len = kept;
        kept != 0
    }

    /// Section 6.1.3 (d) for certificate `depth`, whose policies are `policies`:
    /// `previous_mappings` are the policy mappings of the certificate before it, and
    /// `any_policy` whether step (2)'s condition holds. Reports whether the tree is still
    /// one, or is now NULL.
    pub(in crate::certpath) fn process(
        &mut self,
        depth: usize,
        policies: &CertificatePolicies<'a>,
        previous_mappings: Option<&PolicyMappings<'a>>,
        any_policy: bool,
        comparisons: &mut Comparisons,
    ) -> Result<bool, CertPathReason> {
        let malformed = |e: crate::asn1::Error| CertPathReason::Malformed(e.into());
        let parents = self.len;
        let mut any_qualifiers = None;
        for policy in policies.iter() {
            let policy = policy.map_err(malformed)?;
            if policy.policy_identifier == ANY_POLICY {
                any_qualifiers = Some(policy.policy_qualifiers);
                continue;
            }
            // (1) (i): a child of each node that expects the policy.
            let mut matched = false;
            for parent in 0..parents {
                let at_depth = self.node(parent).is_some_and(|n| n.depth + 1 == depth);
                if at_depth
                    && self.expects(
                        parent,
                        &policy.policy_identifier,
                        previous_mappings,
                        comparisons,
                    )?
                {
                    matched = true;
                    self.add(
                        parent,
                        policy.policy_identifier.clone(),
                        policy.policy_qualifiers.clone(),
                        depth,
                        false,
                    )?;
                }
            }
            // (1) (ii): or else a child of the node for anyPolicy.
            if !matched {
                let any = (0..parents).find(|&parent| {
                    self.node(parent)
                        .is_some_and(|n| n.depth + 1 == depth && n.valid_policy == ANY_POLICY)
                });
                if let Some(parent) = any {
                    self.add(
                        parent, policy.policy_identifier, policy.policy_qualifiers, depth, false,
                    )?;
                }
            }
        }
        // (2): anyPolicy stands for each expected policy that has no child yet.
        if let (Some(qualifiers), true) = (any_qualifiers, any_policy) {
            for parent in 0..parents {
                let Some(node) = self.node(parent).filter(|n| n.depth + 1 == depth) else {
                    continue;
                };
                if !node.mapped {
                    let expected = node.valid_policy.clone();
                    if !self.has_child(parent, Some(&expected)) {
                        self.add(parent, expected, qualifiers.clone(), depth, false)?;
                    }
                    continue;
                }
                let issuer = node.valid_policy.clone();
                for mapping in previous_mappings.into_iter().flat_map(PolicyMappings::iter) {
                    let mapping = mapping.map_err(malformed)?;
                    comparisons.spend(1)?;
                    let expected = mapping.subject_domain_policy;
                    if mapping.issuer_domain_policy == issuer
                        && !self.has_child(parent, Some(&expected))
                    {
                        self.add(parent, expected, qualifiers.clone(), depth, false)?;
                    }
                }
            }
        }
        Ok(self.prune(depth))
    }

    /// Section 6.1.4 (b) for certificate `depth`, whose policy mappings are `mappings`:
    /// with `allowed`, step (1), and without, step (2). `any_qualifiers` are the qualifiers
    /// of `anyPolicy` in that certificate's policies. Reports whether the tree is still
    /// one.
    pub(in crate::certpath) fn map(
        &mut self,
        depth: usize,
        mappings: &PolicyMappings<'a>,
        allowed: bool,
        any_qualifiers: &Qualifiers<'a>,
    ) -> Result<bool, CertPathReason> {
        for mapping in mappings.iter() {
            let issuer =
                mapping.map_err(|e| CertPathReason::Malformed(e.into()))?.issuer_domain_policy;
            let mut found = false;
            for i in 0..self.len {
                let Some(node) = self.nodes.get_mut(i).and_then(Option::as_mut) else { continue };
                if node.depth == depth && node.valid_policy == issuer {
                    found = true;
                    if allowed {
                        node.mapped = true;
                    } else {
                        self.remove(i);
                    }
                }
            }
            if found || !allowed {
                continue;
            }
            // "generate a child node of the node of depth i-1 that has a valid_policy of
            // anyPolicy": the parent of this depth's node for anyPolicy.
            let any =
                self.at(depth).find(|(_, n)| n.valid_policy == ANY_POLICY).map(|(_, n)| n.parent);
            if let Some(parent) = any {
                self.add(parent, issuer, any_qualifiers.clone(), depth, true)?;
            }
        }
        Ok(self.prune(depth))
    }

    /// Section 6.1.5 (g) (iii): the intersection of the tree, whose deepest nodes are at
    /// `depth`, with a user-initial-policy-set that is not any-policy. Reports whether the
    /// tree is still one.
    pub(in crate::certpath) fn intersect(
        &mut self,
        depth: usize,
        initial_policies: &[OID<'a>],
    ) -> Result<bool, CertPathReason> {
        // 1. and 2.: of the nodes whose parent is for anyPolicy, those for a policy that is
        // neither in the set nor anyPolicy go, and `prune` takes their descendants.
        let in_node_set = |tree: &Self, i: usize| {
            i != 0
                && tree.node(i).is_some_and(|n| {
                    tree.node(n.parent).is_some_and(|parent| parent.valid_policy == ANY_POLICY)
                })
        };
        for i in 1..self.len {
            let outside = in_node_set(self, i)
                && self.node(i).is_some_and(|n| {
                    n.valid_policy != ANY_POLICY && !initial_policies.contains(&n.valid_policy)
                });
            if outside {
                self.remove(i);
            }
        }
        // 3.: the target's node for anyPolicy becomes one node for each policy of the set
        // that has none.
        let any = self
            .at(depth)
            .find(|(_, n)| n.valid_policy == ANY_POLICY)
            .map(|(i, n)| (i, n.parent, n.qualifiers.clone()));
        if let Some((any, parent, qualifiers)) = any {
            for policy in initial_policies {
                let present = (1..self.len).any(|i| {
                    in_node_set(self, i) && self.node(i).is_some_and(|n| n.valid_policy == *policy)
                });
                if !present && *policy != ANY_POLICY {
                    self.add(parent, policy.clone(), qualifiers.clone(), depth, false)?;
                }
            }
            self.remove(any);
        }
        // 4.
        Ok(self.prune(depth))
    }
}
