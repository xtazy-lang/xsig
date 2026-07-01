use std::fmt;

#[derive(Debug)]
pub enum XsigError {
    Io(std::io::Error),
    Rsa(rsa::errors::Error),
    Base64(base64::DecodeError),
    Fips204(&'static str),
    Custom(String),
}

impl fmt::Display for XsigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XsigError::Io(e) => write!(f, "I/O error: {}", e),
            XsigError::Rsa(e) => write!(f, "RSA error: {}", e),
            XsigError::Base64(e) => write!(f, "Base64 error: {}", e),
            XsigError::Fips204(e) => write!(f, "Dilithium error: {}", e),
            XsigError::Custom(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for XsigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            XsigError::Io(e) => Some(e),
            XsigError::Rsa(e) => Some(e),
            XsigError::Base64(e) => Some(e),
            XsigError::Fips204(_) => None,
            XsigError::Custom(_) => None,
        }
    }
}

impl From<std::io::Error> for XsigError {
    fn from(e: std::io::Error) -> Self {
        XsigError::Io(e)
    }
}

impl From<rsa::errors::Error> for XsigError {
    fn from(e: rsa::errors::Error) -> Self {
        XsigError::Rsa(e)
    }
}

impl From<base64::DecodeError> for XsigError {
    fn from(e: base64::DecodeError) -> Self {
        XsigError::Base64(e)
    }
}

impl From<&'static str> for XsigError {
    fn from(e: &'static str) -> Self {
        XsigError::Fips204(e)
    }
}

impl From<String> for XsigError {
    fn from(e: String) -> Self {
        XsigError::Custom(e)
    }
}
