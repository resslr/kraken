//! Append-only, hash-linked, hybrid-signed commit log. Replicas converge by
//! exchanging commits and replaying them in (lamport, id) order.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{sha256, sig::HybridSignature};
use crate::identity::{Identity, PublicIdentity};
use crate::model::Id;
use crate::serde_util::{from_cbor, to_cbor};
use crate::{Error, Result};

pub const COMMIT_VERSION: u8 = 1;
const SIG_CONTEXT: &[u8] = b"kraken/v1/commit";

pub type CommitId = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Account,
    Persona(Id),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub scope: Scope,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitBody {
    pub version: u8,
    #[serde(with = "crate::serde_util::bytes32")]
    pub author: [u8; 32],
    pub parents: Vec<serde_bytes::ByteBuf>,
    pub lamport: u64,
    pub timestamp_ms: u64,
    pub envelopes: Vec<Envelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCommit {
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub signature: HybridSignature,
}

impl SignedCommit {
    pub fn id(&self) -> CommitId {
        sha256(&[b"kraken/v1/commit-id", &self.body])
    }

    // Rounded up: CBOR adds field names and lengths.
    pub(crate) fn size(&self) -> usize {
        self.body.len() + self.signature.ed25519.len() + self.signature.ml_dsa_65.len() + 128
    }

    pub(crate) fn sign(identity: &Identity, body: &CommitBody) -> Result<Self> {
        let body = to_cbor(body)?;
        let signature = identity.signer.sign(SIG_CONTEXT, &body)?;
        Ok(Self { body, signature })
    }

    fn verify(&self, authors: &[PublicIdentity], check: Check) -> Result<CommitBody> {
        let body: CommitBody = from_cbor(&self.body)?;
        if body.version != COMMIT_VERSION {
            return Err(Error::InvalidCommit("unsupported version"));
        }
        let author =
            authors.iter().find(|a| a.fingerprint().is_ok_and(|f| f == body.author)).ok_or(Error::UnknownAuthor)?;
        if check == Check::Full {
            author.sig.verify(SIG_CONTEXT, &self.body, &self.signature)?;
        }
        Ok(body)
    }
}

pub(crate) fn parent_ids(body: &CommitBody) -> Result<Vec<CommitId>> {
    body.parents.iter().map(|p| p.as_slice().try_into().map_err(|_| Error::InvalidCommit("bad parent id"))).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    Full,
    // Only for bytes whose signatures were all verified before; see `Vault::resume`.
    SkipSignatures,
}

#[derive(Default, Clone)]
pub struct Log {
    commits: BTreeMap<CommitId, (SignedCommit, CommitBody)>,
    heads: BTreeSet<CommitId>,
}

impl Log {
    pub fn len(&self) -> usize {
        self.commits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.commits.is_empty()
    }

    pub fn contains(&self, id: &CommitId) -> bool {
        self.commits.contains_key(id)
    }

    pub fn heads(&self) -> Vec<CommitId> {
        self.heads.iter().copied().collect()
    }

    pub fn next_lamport(&self) -> u64 {
        self.heads.iter().filter_map(|h| self.commits.get(h)).map(|(_, b)| b.lamport).max().unwrap_or(0) + 1
    }

    /// New local commits are stamped above this.
    pub fn max_timestamp(&self) -> u64 {
        self.commits.values().map(|(_, b)| b.timestamp_ms).max().unwrap_or(0)
    }

    /// About how many bytes the commits take in a vault file.
    pub(crate) fn size(&self) -> usize {
        self.commits.values().map(|(c, _)| c.size()).sum()
    }

    pub fn signed(&self) -> impl Iterator<Item = &SignedCommit> {
        self.ordered().into_iter().map(|(_, s, _)| s)
    }

    pub fn ordered(&self) -> Vec<(CommitId, &SignedCommit, &CommitBody)> {
        let mut v: Vec<_> = self.commits.iter().map(|(id, (s, b))| (*id, s, b)).collect();
        v.sort_by_key(|(id, _, body)| (body.lamport, *id));
        v
    }

    // Returns Ok(false) for a commit already present.
    pub fn insert(&mut self, commit: SignedCommit, authors: &[PublicIdentity]) -> Result<bool> {
        self.insert_with(commit, authors, Check::Full)
    }

    pub(crate) fn insert_with(
        &mut self,
        commit: SignedCommit,
        authors: &[PublicIdentity],
        check: Check,
    ) -> Result<bool> {
        let id = commit.id();
        if self.commits.contains_key(&id) {
            return Ok(false);
        }
        let body = commit.verify(authors, check)?;
        let parents = parent_ids(&body)?;
        if parents.is_empty() && !self.commits.is_empty() {
            return Err(Error::InvalidCommit("second root commit"));
        }
        let mut max_parent = 0;
        for p in &parents {
            let (_, pb) = self.commits.get(p).ok_or(Error::MissingParent)?;
            max_parent = max_parent.max(pb.lamport);
        }
        if body.lamport <= max_parent || (parents.is_empty() && body.lamport != 1) {
            return Err(Error::InvalidCommit("lamport clock does not advance"));
        }
        for p in &parents {
            self.heads.remove(p);
        }
        self.heads.insert(id);
        self.commits.insert(id, (commit, body));
        Ok(true)
    }
}
