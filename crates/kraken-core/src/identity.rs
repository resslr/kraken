use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    kem::KemSecretKey,
    sha256,
    sig::{HybridPublicKey, HybridSigner},
};
use crate::{Result, rand, serde_util::to_cbor};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    #[serde(with = "serde_bytes")]
    pub kem: Vec<u8>,
    pub sig: HybridPublicKey,
}

impl PublicIdentity {
    pub fn fingerprint(&self) -> Result<[u8; 32]> {
        Ok(sha256(&[b"kraken/v1/identity", &to_cbor(self)?]))
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct IdentitySeeds {
    kem: [u8; 32],
    ed25519: [u8; 32],
    ml_dsa_65: [u8; 32],
}

impl IdentitySeeds {
    pub(crate) fn generate() -> Result<Self> {
        Ok(Self { kem: rand::bytes()?, ed25519: rand::bytes()?, ml_dsa_65: rand::bytes()? })
    }
}

pub struct Identity {
    pub(crate) kem: KemSecretKey,
    pub(crate) signer: HybridSigner,
    pub(crate) public: PublicIdentity,
    pub(crate) fingerprint: [u8; 32],
}

impl Identity {
    pub(crate) fn from_seeds(seeds: IdentitySeeds) -> Result<Self> {
        let kem = KemSecretKey::from_seed(seeds.kem);
        let signer = HybridSigner::from_seeds(&seeds.ed25519, &seeds.ml_dsa_65);
        let public = PublicIdentity { kem: kem.public_key()?, sig: signer.public_key().clone() };
        let fingerprint = public.fingerprint()?;
        Ok(Self { kem, signer, public, fingerprint })
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn open_sealed(&self, info: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        self.kem.open(info, sealed)
    }
}
