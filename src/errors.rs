//! Error types returned by the 1Password SDK.

use serde::Deserialize;

/// Errors returned by 1Password SDK operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The 1Password desktop app session has expired.
    #[error("{0}")]
    DesktopSessionExpired(String),

    /// The 1Password service account or account rate limit was exceeded.
    #[error("{0}")]
    RateLimitExceeded(String),

    /// Authentication has expired and must be refreshed.
    #[error("{0}")]
    AuthExpired(String),

    /// A structured error returned by the 1Password SDK core.
    #[error("{message}")]
    Core {
        /// The error category name reported by the SDK core.
        name: String,
        /// The human-readable error message reported by the SDK core.
        message: String,
    },

    /// The serialized invocation payload exceeded the FFI message limit.
    #[error("message size ({size} bytes) exceeds the limit of {limit} bytes")]
    MessageTooLarge {
        /// Actual serialized payload size in bytes.
        size: usize,
        /// Maximum permitted payload size in bytes.
        limit: usize,
    },

    /// Invalid client configuration provided by the caller.
    #[error("invalid client configuration: {0}")]
    InvalidConfig(String),

    /// An error from the underlying WebAssembly runtime.
    #[error("{0}")]
    Runtime(String),

    /// Failed to serialize a request or deserialize a response.
    ///
    /// Keeps only category and source position so malformed JSON payloads
    /// containing decrypted secrets are never quoted in error messages.
    #[error("JSON serialization error ({category:?}) at line {line}, column {column}")]
    Serialization {
        /// Serde JSON error category.
        category: serde_json::error::Category,
        /// 1-based line number where the error occurred.
        line: usize,
        /// 1-based column number where the error occurred.
        column: usize,
    },
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization {
            category: err.classify(),
            line: err.line(),
            column: err.column(),
        }
    }
}

/// Convenience result alias for SDK operations.
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Deserialize)]
struct WireError {
    name: String,
    message: String,
}

/// Parses an error string returned from the SDK core into a typed [`Error`].
///
/// Extism may include surrounding context around the plugin's JSON error string,
/// so this checks both the full string and the outermost JSON object if present.
pub(crate) fn unmarshal_error(raw: &str) -> Error {
    let trimmed = raw.trim();
    let parsed = serde_json::from_str::<WireError>(trimmed).ok().or_else(|| {
        let start = trimmed.find('{')?;
        let end = trimmed.rfind('}')?;
        if end < start {
            return None;
        }
        serde_json::from_str::<WireError>(&trimmed[start..=end]).ok()
    });

    match parsed {
        Some(wire) => match wire.name.as_str() {
            "DesktopSessionExpired" => Error::DesktopSessionExpired(wire.message),
            "RateLimitExceeded" => Error::RateLimitExceeded(wire.message),
            "AuthExpired" => Error::AuthExpired(wire.message),
            _ => Error::Core {
                name: wire.name,
                message: wire.message,
            },
        },
        None => Error::Runtime(trimmed.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmarshals_known_wire_errors() {
        let err = unmarshal_error(r#"{"name":"RateLimitExceeded","message":"too many requests"}"#);
        assert!(matches!(err, Error::RateLimitExceeded(ref msg) if msg == "too many requests"));

        let err = unmarshal_error(r#"{"name":"AuthExpired","message":"token expired"}"#);
        assert!(matches!(err, Error::AuthExpired(ref msg) if msg == "token expired"));

        let err =
            unmarshal_error(r#"{"name":"DesktopSessionExpired","message":"session expired"}"#);
        assert!(matches!(err, Error::DesktopSessionExpired(ref msg) if msg == "session expired"));
    }

    #[test]
    fn unmarshals_generic_core_error_with_prefix() {
        let raw = r#"Plugin error: {"name":"Internal","message":"invalid client id"}"#;
        let err = unmarshal_error(raw);
        assert!(matches!(
            err,
            Error::Core { ref name, ref message }
                if name == "Internal" && message == "invalid client id"
        ));
    }

    #[test]
    fn falls_back_to_runtime_error_for_plain_text() {
        let err = unmarshal_error("unexpected wasm trap");
        assert!(matches!(err, Error::Runtime(ref msg) if msg == "unexpected wasm trap"));
    }

    #[test]
    fn serialization_error_never_quotes_input_values() {
        let serde_err =
            serde_json::from_str::<u64>(r#""SECRET_MARKER_XYZ""#).expect_err("type err");
        let err = Error::from(serde_err);
        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(!display.contains("SECRET_MARKER_XYZ"), "{display}");
        assert!(!debug.contains("SECRET_MARKER_XYZ"), "{debug}");
    }
}
