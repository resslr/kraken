use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Rng,
    Kdf,
    KdfParamsOutOfRange,
    Crypto,
    WrongPassword,
    BadSignature,
    UnknownAuthor,
    MissingParent,
    InvalidCommit(&'static str),
    Encoding,
    UnknownPersona,
    UnknownItem,
    UnknownPasskey,
    InvalidInput(&'static str),
    UnsupportedFormat(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rng => f.write_str("system random number generator failed"),
            Error::Kdf => f.write_str("key derivation failed"),
            Error::KdfParamsOutOfRange => f.write_str("key derivation parameters out of allowed range"),
            Error::Crypto => f.write_str("decryption or key operation failed"),
            Error::WrongPassword => f.write_str("wrong master password"),
            Error::BadSignature => f.write_str("signature verification failed"),
            Error::UnknownAuthor => f.write_str("commit author is not a known identity"),
            Error::MissingParent => f.write_str("commit references an unknown parent"),
            Error::InvalidCommit(why) => write!(f, "invalid commit: {why}"),
            Error::Encoding => f.write_str("malformed encoded data"),
            Error::UnknownPersona => f.write_str("unknown persona"),
            Error::UnknownItem => f.write_str("unknown item"),
            Error::UnknownPasskey => f.write_str("no passkey for this site"),
            Error::InvalidInput(why) => write!(f, "invalid input: {why}"),
            Error::UnsupportedFormat(v) => write!(f, "unsupported vault format version {v}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
