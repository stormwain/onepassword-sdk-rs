//! Error types returned by the 1Password SDK.
//!
//! All variants emit fixed, redacted descriptions for both `Display` and `Debug`
//! and never carry raw wire messages, runtime text, URLs, hostnames, schemes,
//! paths, queries, or parsed secret payloads.

use serde::Deserialize;

use crate::core::http::TransportFailure;

/// Fixed phase of an HTTP call where a transport policy refusal occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPhase {
    /// Initial HTTP request validation before sending.
    Initial,
    /// Redirect target evaluation before following a hop.
    Redirect,
    /// Reading the HTTP response body.
    Response,
}

/// Fixed reason why an outbound HTTP request or redirect was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportReason {
    /// URL could not be parsed or built.
    MalformedUrl,
    /// URL carried embedded userinfo credentials.
    DisallowedUserinfo,
    /// URL used a scheme other than HTTPS.
    DisallowedScheme,
    /// URL used a port other than 443.
    DisallowedPort,
    /// Target host is outside the approved 1Password domain boundary.
    DisallowedHost,
    /// Download redirect targeted a content domain in a different region.
    RegionMismatch,
    /// Cross-origin redirects are not permitted for this SDK operation.
    CrossOriginNotAllowed,
    /// Only bodyless `GET` requests from the initial hop may cross to a content origin.
    DisallowedMethodOrBody,
    /// Redirect hop count (total or cross-origin) exceeded the configured bound.
    RedirectLimit,
}

/// Fixed classification of an outbound HTTP target without storing untrusted text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationClass {
    /// Approved `*.1password.com` API subdomain.
    ApiCom,
    /// Approved `*.1password.ca` API subdomain.
    ApiCa,
    /// Approved `*.1password.eu` API subdomain.
    ApiEu,
    /// Approved `*.1passwordusercontent.com` content subdomain.
    ContentCom,
    /// Approved `*.1passwordusercontent.ca` content subdomain.
    ContentCa,
    /// Approved `*.1passwordusercontent.eu` content subdomain.
    ContentEu,
    /// Raw IPv4 or IPv6 address literal.
    IpLiteral,
    /// Any other domain name.
    OtherDomain,
    /// Missing or unclassifiable destination.
    Unknown,
}

/// Classified category for structured errors returned by the 1Password SDK core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreErrorKind {
    /// Service account token could not be parsed.
    ServiceAccountTokenParsing,
    /// Authentication or authorization failure reported by the SDK core.
    Auth,
    /// Item or vault API failure reported by the SDK core.
    ItemApi,
    /// Secret reference resolution failed.
    ResolvingSecretReference,
    /// Secret reference syntax could not be parsed.
    ParsingSecretReference,
    /// Password generation failed.
    GeneratingPassword,
    /// Private key parsing or formatting failed.
    ParsingPrivateKey,
    /// Client configuration was rejected by the SDK core.
    InvalidConfiguration,
    /// Customer-managed secret parsing failed.
    CustomerManagedSecretParsing,
    /// Workload keyset decryption failed.
    WorkloadKeysetDecryption,
    /// No client key exists for the requested identity.
    NoClientKeyForIdentity,
    /// Invalid secret reference URI.
    InvalidReference,
    /// Internal SDK core error.
    Internal,
    /// Any other structured core error.
    Other,
}

/// Classified category for host or WebAssembly runtime failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeErrorKind {
    /// Failed to load or instantiate the embedded WebAssembly core.
    PluginInit,
    /// The shared plugin lock was poisoned.
    LockPoisoned,
    /// An outbound HTTP request failed (network, TLS, timeout, size cap, or 5xx).
    Transport,
    /// The SDK core returned a non-UTF-8 or otherwise invalid host response.
    InvalidResponse,
    /// Another unclassified runtime failure occurred.
    Other,
}

/// Errors returned by 1Password SDK operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The 1Password desktop app session has expired.
    #[error("1Password desktop app session has expired")]
    DesktopSessionExpired,

    /// The 1Password service account or account rate limit was exceeded.
    #[error("1Password rate limit exceeded")]
    RateLimitExceeded,

    /// Authentication has expired and must be refreshed.
    #[error("1Password authentication has expired")]
    AuthExpired,

    /// A structured error returned by the 1Password SDK core.
    #[error("1Password SDK core error ({kind:?})")]
    Core {
        /// Classified error category reported by the SDK core.
        kind: CoreErrorKind,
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
    InvalidConfig(&'static str),

    /// An outbound HTTP request or redirect violated the transport policy.
    ///
    /// Carries only fixed enum classes, status code, and hop count; never echoes
    /// untrusted hostnames, schemes, paths, queries, or headers.
    #[error(
        "1Password SDK transport policy refusal (phase={phase:?}, reason={reason:?}, destination={destination:?}, status={status}, hop={hop})"
    )]
    TransportPolicy {
        /// Phase where the policy check failed.
        phase: TransportPhase,
        /// Fixed reason for refusal.
        reason: TransportReason,
        /// Fixed destination family classification.
        destination: DestinationClass,
        /// HTTP status code that triggered a redirect, or `0` on initial validation.
        status: u16,
        /// Zero-based hop index.
        hop: u8,
    },

    /// An error from the underlying WebAssembly runtime or transport boundary.
    #[error("1Password SDK runtime error ({kind:?})")]
    Runtime {
        /// Classified runtime failure category.
        kind: RuntimeErrorKind,
    },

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

#[derive(Deserialize)]
struct WireError {
    name: String,
}

/// Classifies a failed core call from the wire error envelope, last HTTP status,
/// and any host transport failure.
///
/// External error text is classified into fixed variants and discarded so neither
/// `Display` nor `Debug` can echo raw core or runtime strings.
pub(crate) fn classify_error(
    raw: &str,
    last_http_status: u16,
    transport_failure: Option<TransportFailure>,
) -> Error {
    if last_http_status == 429 {
        return Error::RateLimitExceeded;
    }
    if let Some(failure) = transport_failure {
        return match failure {
            TransportFailure::Policy {
                phase,
                reason,
                destination,
                status,
                hop,
            } => Error::TransportPolicy {
                phase,
                reason,
                destination,
                status,
                hop,
            },
            TransportFailure::Timeout
            | TransportFailure::Network
            | TransportFailure::ResponseLimit => Error::Runtime {
                kind: RuntimeErrorKind::Transport,
            },
        };
    }
    if (500..=599).contains(&last_http_status) {
        return Error::Runtime {
            kind: RuntimeErrorKind::Transport,
        };
    }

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
            "DesktopSessionExpired" => Error::DesktopSessionExpired,
            "RateLimitExceeded" => Error::RateLimitExceeded,
            "AuthExpired" => Error::AuthExpired,
            "ServiceAccountTokenParsing" => Error::Core {
                kind: CoreErrorKind::ServiceAccountTokenParsing,
            },
            "Auth" => Error::Core {
                kind: CoreErrorKind::Auth,
            },
            "ItemApi" => Error::Core {
                kind: CoreErrorKind::ItemApi,
            },
            "ResolvingSecretReference" => Error::Core {
                kind: CoreErrorKind::ResolvingSecretReference,
            },
            "ParsingSecretReference" => Error::Core {
                kind: CoreErrorKind::ParsingSecretReference,
            },
            "GeneratingPassword" => Error::Core {
                kind: CoreErrorKind::GeneratingPassword,
            },
            "ParsingPrivateKey" => Error::Core {
                kind: CoreErrorKind::ParsingPrivateKey,
            },
            "InvalidConfiguration" => Error::Core {
                kind: CoreErrorKind::InvalidConfiguration,
            },
            "CustomerManagedSecretParsing" => Error::Core {
                kind: CoreErrorKind::CustomerManagedSecretParsing,
            },
            "WorkloadKeysetDecryption" => Error::Core {
                kind: CoreErrorKind::WorkloadKeysetDecryption,
            },
            "NoClientKeyForIdentity" => Error::Core {
                kind: CoreErrorKind::NoClientKeyForIdentity,
            },
            "InvalidReference" => Error::Core {
                kind: CoreErrorKind::InvalidReference,
            },
            "Internal" => Error::Core {
                kind: CoreErrorKind::Internal,
            },
            _ => Error::Core {
                kind: CoreErrorKind::Other,
            },
        },
        None => Error::Runtime {
            kind: RuntimeErrorKind::Other,
        },
    }
}

/// Parses an error string returned from the SDK core without transport context.
#[cfg(test)]
pub(crate) fn unmarshal_error(raw: &str) -> Error {
    classify_error(raw, 0, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "SECRET_CANARY_98412";

    fn assert_masked(err: &Error) {
        let display = format!("{err}");
        let debug = format!("{err:?} {err:#?}");
        assert!(!display.contains(CANARY), "Display leaked: {display}");
        assert!(!debug.contains(CANARY), "Debug leaked: {debug}");
    }

    #[test]
    fn unmarshals_known_wire_errors_without_echoing_messages() {
        let rate = unmarshal_error(&format!(
            r#"{{"name":"RateLimitExceeded","message":"{CANARY}"}}"#
        ));
        assert_eq!(rate, Error::RateLimitExceeded);
        assert_masked(&rate);

        let auth = unmarshal_error(&format!(r#"{{"name":"AuthExpired","message":"{CANARY}"}}"#));
        assert_eq!(auth, Error::AuthExpired);
        assert_masked(&auth);

        let desktop = unmarshal_error(&format!(
            r#"{{"name":"DesktopSessionExpired","message":"{CANARY}"}}"#
        ));
        assert_eq!(desktop, Error::DesktopSessionExpired);
        assert_masked(&desktop);
    }

    #[test]
    fn distinguishes_core_error_categories_and_masks_messages() {
        let auth_err = unmarshal_error(&format!(r#"{{"name":"Auth","message":"{CANARY}"}}"#));
        let item_err = unmarshal_error(&format!(r#"{{"name":"ItemApi","message":"{CANARY}"}}"#));
        let ref_err = unmarshal_error(&format!(
            r#"{{"name":"ResolvingSecretReference","message":"{CANARY}"}}"#
        ));
        assert_eq!(
            auth_err,
            Error::Core {
                kind: CoreErrorKind::Auth,
            }
        );
        assert_eq!(
            item_err,
            Error::Core {
                kind: CoreErrorKind::ItemApi,
            }
        );
        assert_eq!(
            ref_err,
            Error::Core {
                kind: CoreErrorKind::ResolvingSecretReference,
            }
        );
        assert_ne!(auth_err, item_err);
        assert_masked(&auth_err);
        assert_masked(&item_err);
        assert_masked(&ref_err);
    }

    #[test]
    fn classify_promotes_http_429_5xx_policy_and_transport_failures() {
        let signin_429 = classify_error(
            &format!(r#"{{"name":"Auth","message":"{CANARY}"}}"#),
            429,
            None,
        );
        assert_eq!(signin_429, Error::RateLimitExceeded);
        assert_masked(&signin_429);

        let signin_401 = classify_error(
            &format!(r#"{{"name":"Auth","message":"{CANARY}"}}"#),
            401,
            None,
        );
        assert_eq!(
            signin_401,
            Error::Core {
                kind: CoreErrorKind::Auth,
            }
        );
        assert_masked(&signin_401);

        let signin_503 = classify_error(
            &format!(r#"{{"name":"Auth","message":"{CANARY}"}}"#),
            503,
            None,
        );
        assert_eq!(
            signin_503,
            Error::Runtime {
                kind: RuntimeErrorKind::Transport,
            }
        );
        assert_masked(&signin_503);

        let policy_err = classify_error(
            &format!("host trap: {CANARY}"),
            0,
            Some(TransportFailure::Policy {
                phase: TransportPhase::Redirect,
                reason: TransportReason::RegionMismatch,
                destination: DestinationClass::ContentEu,
                status: 302,
                hop: 1,
            }),
        );
        assert_eq!(
            policy_err,
            Error::TransportPolicy {
                phase: TransportPhase::Redirect,
                reason: TransportReason::RegionMismatch,
                destination: DestinationClass::ContentEu,
                status: 302,
                hop: 1,
            }
        );
        assert_masked(&policy_err);

        for failure in [
            TransportFailure::Timeout,
            TransportFailure::Network,
            TransportFailure::ResponseLimit,
        ] {
            let err = classify_error(&format!("host trap: {CANARY}"), 0, Some(failure));
            assert_eq!(
                err,
                Error::Runtime {
                    kind: RuntimeErrorKind::Transport,
                }
            );
            assert_masked(&err);
        }
    }

    #[test]
    fn unmarshals_generic_core_error_with_prefix_and_masks_name_and_message() {
        let raw = format!(r#"Plugin error: {{"name":"Internal","message":"{CANARY}"}}"#);
        let err = unmarshal_error(&raw);
        assert_eq!(
            err,
            Error::Core {
                kind: CoreErrorKind::Internal,
            }
        );
        assert_masked(&err);

        let custom_name = format!(r#"{{"name":"{CANARY}","message":"{CANARY}"}}"#);
        let other = unmarshal_error(&custom_name);
        assert_eq!(
            other,
            Error::Core {
                kind: CoreErrorKind::Other,
            }
        );
        assert_masked(&other);
    }

    #[test]
    fn falls_back_to_masked_runtime_error_for_plain_text() {
        let err = unmarshal_error(&format!("unexpected trap: {CANARY}"));
        assert_eq!(
            err,
            Error::Runtime {
                kind: RuntimeErrorKind::Other,
            }
        );
        assert_masked(&err);
    }

    #[test]
    fn serialization_error_never_quotes_input_values() {
        let serde_err =
            serde_json::from_str::<u64>(&format!(r#""{CANARY}""#)).expect_err("type err");
        let err = Error::from(serde_err);
        assert!(matches!(err, Error::Serialization { .. }));
        assert_masked(&err);
    }
}
