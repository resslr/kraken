use crate::{Error, Result};

pub(crate) fn bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Rng)?;
    Ok(out)
}

pub(crate) fn id() -> Result<String> {
    Ok(hex::encode(bytes::<16>()?))
}
