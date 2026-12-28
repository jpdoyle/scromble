#![deny(warnings)]
use std::fmt;

pub(crate) enum ScrombleError {
    TooShort,
    BadHmac,
    FileChanged,
    Overflow,
    OutfileIsInfile,
    KeyDerivation(argon2::Error),
    InvalidPadFactor(f32),
}

impl fmt::Display for ScrombleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScrombleError::TooShort => {
                write!(f, "File is too short to be a valid scromble file")
            }
            ScrombleError::BadHmac => {
                write!(f, "Ciphertext has an invalid HMAC")
            }
            ScrombleError::FileChanged => {
                write!(f, "File contents changed while decrypting")
            }
            ScrombleError::Overflow => {
                write!(f, "An integer overflow occurred")
            }
            ScrombleError::OutfileIsInfile => {
                write!(
                    f,
                    "Output file and input file must be different"
                )
            }
            ScrombleError::KeyDerivation(e) => {
                write!(f, "Key derivation failed: {}", e)
            }
            ScrombleError::InvalidPadFactor(factor) => {
                write!(
                    f,
                    "Invalid --max-pad-factor {}: must be between 0 and 100",
                    factor
                )
            }
        }
    }
}

impl fmt::Debug for ScrombleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (&self as &dyn fmt::Display).fmt(f)
    }
}

impl std::error::Error for ScrombleError {}

