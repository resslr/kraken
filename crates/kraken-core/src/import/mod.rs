//! Reads exports of other password managers. Whatever Kraken has no field for goes into the notes.

mod bitwarden;
mod csv;
mod onepassword;
mod zip;

use zeroize::{Zeroize, Zeroizing};

use crate::passkey::Passkey;
use crate::vault::ItemInput;
use crate::{Error, Result};

/// Also bounds what a compressed 1Password export may expand to.
pub const MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Bitwarden,
    // The `export.data` file from inside a .1pux export.
    OnePassword,
    Csv,
}

impl std::str::FromStr for Format {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "bitwarden" => Ok(Self::Bitwarden),
            "1password" => Ok(Self::OnePassword),
            "csv" => Ok(Self::Csv),
            _ => Err(Error::InvalidInput("unknown import format")),
        }
    }
}

#[derive(Default)]
pub(crate) struct Imported {
    pub input: ItemInput,
    pub folder: Option<String>,
    pub old_passwords: Vec<String>,
    pub passkeys: Vec<Passkey>,
    pub skipped_passkeys: usize,
}

impl Drop for Imported {
    fn drop(&mut self) {
        self.input.zeroize();
        self.old_passwords.zeroize();
    }
}

pub(crate) fn read(format: Format, text: &str) -> Result<Vec<Imported>> {
    if text.len() > MAX_BYTES {
        return Err(Error::InvalidInput("the export is too large"));
    }
    match format {
        Format::Bitwarden => bitwarden::read(text),
        Format::OnePassword => onepassword::read(text),
        Format::Csv => csv::read(text),
    }
}

/// Takes the item data out of a .1pux file, which is a zip archive.
pub fn unpack_1pux(file: &[u8]) -> Result<Zeroizing<String>> {
    let mut data = zip::entry(file, "export.data", MAX_BYTES)?;
    match String::from_utf8(std::mem::take(&mut *data)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(Error::Encoding)
        }
    }
}
