//! Hybrid signatures: Ed25519 and ML-DSA-65 (FIPS 204). A signature is valid only if both verify.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{Error, Result, rand};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    #[serde(with = "serde_bytes")]
    pub ed25519: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa_65: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    #[serde(with = "serde_bytes")]
    pub ed25519: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa_65: Vec<u8>,
}

pub struct HybridSigner {
    ed: SigningKey,
    ml: MLDSA65SigningKey,
    public: HybridPublicKey,
}

impl Drop for HybridSigner {
    fn drop(&mut self) {
        self.ml.as_mut_slice().zeroize();
    }
}

// Ed25519 has no context parameter, so the context is length-prefixed into the
// message to give it the same domain separation ML-DSA gets natively.
fn ed_message(context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let len = u8::try_from(context.len()).map_err(|_| Error::InvalidInput("context too long"))?;
    let mut m = Vec::with_capacity(1 + context.len() + message.len());
    m.push(len);
    m.extend_from_slice(context);
    m.extend_from_slice(message);
    Ok(m)
}

impl HybridSigner {
    pub fn from_seeds(ed_seed: &[u8; 32], ml_dsa_seed: &[u8; 32]) -> Self {
        let ed = SigningKey::from_bytes(ed_seed);
        let kp = ml_dsa_65::generate_key_pair(*ml_dsa_seed);
        let public = HybridPublicKey {
            ed25519: ed.verifying_key().to_bytes().to_vec(),
            ml_dsa_65: kp.verification_key.as_slice().to_vec(),
        };
        Self { ed, ml: kp.signing_key, public }
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<HybridSignature> {
        let ed = self.ed.sign(&ed_message(context, message)?);
        let ml = ml_dsa_65::sign(&self.ml, message, context, rand::bytes()?)
            .map_err(|_| Error::Crypto)?;
        Ok(HybridSignature { ed25519: ed.to_bytes().to_vec(), ml_dsa_65: ml.as_slice().to_vec() })
    }
}

impl HybridPublicKey {
    pub fn verify(&self, context: &[u8], message: &[u8], sig: &HybridSignature) -> Result<()> {
        let ed_pk: [u8; 32] = self.ed25519.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        let ed_pk = VerifyingKey::from_bytes(&ed_pk).map_err(|_| Error::BadSignature)?;
        let ed_sig = ed25519_dalek::Signature::from_slice(&sig.ed25519).map_err(|_| Error::BadSignature)?;
        ed_pk
            .verify_strict(&ed_message(context, message)?, &ed_sig)
            .map_err(|_| Error::BadSignature)?;

        let ml_pk: [u8; MLDSA65VerificationKey::len()] =
            self.ml_dsa_65.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        let ml_sig: [u8; MLDSA65Signature::len()] =
            sig.ml_dsa_65.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        ml_dsa_65::verify(
            &MLDSA65VerificationKey::new(ml_pk),
            message,
            context,
            &MLDSA65Signature::new(ml_sig),
        )
        .map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> HybridSigner {
        HybridSigner::from_seeds(&rand::bytes().unwrap(), &rand::bytes().unwrap())
    }

    #[test]
    fn sign_verify() {
        let s = signer();
        let sig = s.sign(b"ctx", b"msg").unwrap();
        assert!(s.public_key().verify(b"ctx", b"msg", &sig).is_ok());
        assert!(s.public_key().verify(b"ctx", b"msh", &sig).is_err());
        assert!(s.public_key().verify(b"ctz", b"msg", &sig).is_err());
    }

    #[test]
    fn both_halves_required() {
        let a = signer();
        let b = signer();
        let sa = a.sign(b"c", b"m").unwrap();
        let sb = b.sign(b"c", b"m").unwrap();
        let mixed_ed = HybridSignature { ed25519: sb.ed25519.clone(), ml_dsa_65: sa.ml_dsa_65.clone() };
        let mixed_ml = HybridSignature { ed25519: sa.ed25519.clone(), ml_dsa_65: sb.ml_dsa_65.clone() };
        assert!(a.public_key().verify(b"c", b"m", &mixed_ed).is_err());
        assert!(a.public_key().verify(b"c", b"m", &mixed_ml).is_err());
        let stripped = HybridSignature { ed25519: sa.ed25519.clone(), ml_dsa_65: vec![] };
        assert!(a.public_key().verify(b"c", b"m", &stripped).is_err());
    }

    #[test]
    fn deterministic_keys_from_seeds() {
        let a = HybridSigner::from_seeds(&[1; 32], &[2; 32]);
        let b = HybridSigner::from_seeds(&[1; 32], &[2; 32]);
        assert_eq!(a.public_key(), b.public_key());
    }
}
