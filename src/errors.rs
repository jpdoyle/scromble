use std::fmt;

pub(crate) enum ScrombleError {
    TooShort,
    BadHmac,
    BadLength,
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
            ScrombleError::BadLength => {
                write!(
                    f,
                    "Plaintext length could not be recovered consistently; \
                     the output is incomplete"
                )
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
                    "The output file is the input file; refusing to destroy it"
                )
            }
            ScrombleError::KeyDerivation(e) => {
                write!(f, "Key derivation failed: {}", e)
            }
            ScrombleError::InvalidPadFactor(factor) => {
                write!(
                    f,
                    "Invalid --max-pad-factor {}: must be between 0 and 100                      (without the flag, the scale is between 0.2 and 1.0)",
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
