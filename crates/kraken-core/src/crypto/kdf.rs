use argon2::{Algorithm, Argon2, Block, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{Key32, hkdf32};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub const DEFAULT: Self = Self { memory_kib: 64 * 1024, iterations: 3, parallelism: 4 };
    // OWASP's lowest recommended Argon2id setting.
    pub const MINIMUM: Self = Self { memory_kib: 19 * 1024, iterations: 2, parallelism: 1 };
    // Ceilings: a tampered header must not stall unlock or grow wasm memory, which never shrinks.
    const MAX_MEMORY_KIB: u32 = 256 * 1024;
    const MAX_ITERATIONS: u32 = 10;
    const MAX_PARALLELISM: u32 = 8;

    // Also applied to params read from a vault file.
    pub fn validate(&self) -> Result<()> {
        let ok = (Self::MINIMUM.memory_kib..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (Self::MINIMUM.iterations..=Self::MAX_ITERATIONS).contains(&self.iterations)
            && (1..=Self::MAX_PARALLELISM).contains(&self.parallelism);
        if ok { Ok(()) } else { Err(Error::KdfParamsOutOfRange) }
    }
}

pub struct MasterKeys {
    pub encryption: Key32,
    pub server_auth: Key32,
}

pub fn derive(password: &str, salt: &[u8; 16], params: KdfParams) -> Result<MasterKeys> {
    params.validate()?;
    let argon_params =
        Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32)).map_err(|_| Error::Kdf)?;
    let mut master = Zeroizing::new([0u8; 32]);
    // Own the working memory so it can be wiped: its last blocks determine the key.
    let mut blocks = vec![Block::default(); argon_params.block_count()];
    let hashed = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params).hash_password_into_with_memory(
        password.as_bytes(),
        salt,
        master.as_mut(),
        &mut blocks,
    );
    blocks.zeroize();
    hashed.map_err(|_| Error::Kdf)?;
    Ok(MasterKeys {
        encryption: hkdf32(master.as_ref(), b"kraken/v1/master/encryption"),
        server_auth: hkdf32(master.as_ref(), b"kraken/v1/master/server-auth"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_separated() {
        let salt = [3u8; 16];
        let a = derive("correct horse", &salt, KdfParams::MINIMUM).unwrap();
        let b = derive("correct horse", &salt, KdfParams::MINIMUM).unwrap();
        let c = derive("correct horsf", &salt, KdfParams::MINIMUM).unwrap();
        assert_eq!(*a.encryption, *b.encryption);
        assert_ne!(*a.encryption, *a.server_auth);
        assert_ne!(*a.encryption, *c.encryption);
    }

    #[test]
    fn rejects_out_of_range_params() {
        let weak = KdfParams { memory_kib: 1024, iterations: 1, parallelism: 1 };
        assert_eq!(derive("pw", &[0; 16], weak).err(), Some(Error::KdfParamsOutOfRange));
        let huge = KdfParams { memory_kib: u32::MAX, ..KdfParams::DEFAULT };
        assert!(huge.validate().is_err());
        assert!(KdfParams::DEFAULT.validate().is_ok());
    }
}
