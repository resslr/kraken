//! X-Wing hybrid KEM (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-06) via libcrux.

use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey, key_gen_derand};
use zeroize::Zeroizing;

use super::{Key32, aead, hkdf32};
use crate::{Error, Result, rand};

const ALG: Algorithm = Algorithm::XWingKemDraft06;
pub const PUBLIC_KEY_LEN: usize = 1184 + 32;
pub const CIPHERTEXT_LEN: usize = 1088 + 32;

pub struct KemSecretKey {
    seed: Zeroizing<[u8; 32]>,
}

impl KemSecretKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed: Zeroizing::new(seed) }
    }

    pub fn public_key(&self) -> Result<Vec<u8>> {
        let (_, pk) = key_gen_derand(ALG, self.seed.as_ref()).map_err(|_| Error::Crypto)?;
        Ok(pk.encode())
    }

    fn private_key(&self) -> Result<PrivateKey> {
        let (sk, _) = key_gen_derand(ALG, self.seed.as_ref()).map_err(|_| Error::Crypto)?;
        Ok(sk)
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Key32> {
        let ct = Ct::decode(ALG, ciphertext).map_err(|_| Error::Crypto)?;
        let ss = ct.decapsulate(&self.private_key()?).map_err(|_| Error::Crypto)?;
        to_key(ss.encode())
    }

    pub fn open(&self, info: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < CIPHERTEXT_LEN {
            return Err(Error::Crypto);
        }
        let (ct, body) = sealed.split_at(CIPHERTEXT_LEN);
        let ss = self.decapsulate(ct)?;
        let key = wrap_key(&ss, info);
        aead::open(&key, info, body)
    }
}

pub fn encapsulate(public_key: &[u8]) -> Result<(Key32, Vec<u8>)> {
    // Decoding runs the FIPS 203 encapsulation-key check on the ML-KEM half.
    let pk = PublicKey::decode(ALG, public_key).map_err(|_| Error::Crypto)?;
    let seed = Zeroizing::new(rand::bytes::<64>()?);
    let (ss, ct) = pk.encapsulate_derand(seed.as_ref()).map_err(|_| Error::Crypto)?;
    Ok((to_key(ss.encode())?, ct.encode()))
}

pub fn seal_to(public_key: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let (ss, ct) = encapsulate(public_key)?;
    let mut out = ct;
    out.extend(aead::seal(&wrap_key(&ss, info), info, plaintext)?);
    Ok(out)
}

fn wrap_key(ss: &[u8; 32], info: &[u8]) -> Key32 {
    let mut label = b"kraken/v1/kem-seal/".to_vec();
    label.extend_from_slice(info);
    hkdf32(ss, &label)
}

fn to_key(bytes: Vec<u8>) -> Result<Key32> {
    let bytes = Zeroizing::new(bytes);
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulation_roundtrip() {
        let sk = KemSecretKey::from_seed(rand::bytes().unwrap());
        let pk = sk.public_key().unwrap();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let (ss, ct) = encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
    }

    #[test]
    fn seal_open_and_wrong_recipient() {
        let alice = KemSecretKey::from_seed(rand::bytes().unwrap());
        let bob = KemSecretKey::from_seed(rand::bytes().unwrap());
        let sealed = seal_to(&alice.public_key().unwrap(), b"ctx", b"persona key").unwrap();
        assert_eq!(alice.open(b"ctx", &sealed).unwrap(), b"persona key");
        assert!(alice.open(b"other ctx", &sealed).is_err());
        assert!(bob.open(b"ctx", &sealed).is_err());
    }

    #[test]
    fn rejects_malformed_public_key() {
        assert!(encapsulate(&[0u8; 10]).is_err());
        assert!(encapsulate(&[0xffu8; PUBLIC_KEY_LEN]).is_err());
    }
}
