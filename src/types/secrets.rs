//! Types for resolving secret references and generating passwords.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::items::Response;

/// Response containing a generated password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratePasswordResponse {
    /// The generated password.
    pub password: String,
}

impl std::fmt::Debug for GeneratePasswordResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratePasswordResponse")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// A resolved secret reference value and its source identifiers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedReference {
    /// The resolved secret string.
    pub secret: String,
    /// The item ID containing the secret.
    pub item_id: String,
    /// The vault ID containing the item.
    pub vault_id: String,
}

impl std::fmt::Debug for ResolvedReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedReference")
            .field("secret", &"[REDACTED]")
            .field("item_id", &self.item_id)
            .field("vault_id", &self.vault_id)
            .finish()
    }
}

/// Per-reference error returned by bulk secret resolution.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "message")]
pub enum ResolveReferenceError {
    /// Error parsing the secret reference URI.
    #[serde(rename = "parsing")]
    Parsing(String),
    /// The specified field was not found in the item.
    #[serde(rename = "fieldNotFound")]
    FieldNotFound,
    /// No vault matched the secret reference query.
    #[serde(rename = "vaultNotFound")]
    VaultNotFound,
    /// More than one vault matched the secret reference query.
    #[serde(rename = "tooManyVaults")]
    TooManyVaults,
    /// No item matched the secret reference query.
    #[serde(rename = "itemNotFound")]
    ItemNotFound,
    /// More than one item matched the secret reference query.
    #[serde(rename = "tooManyItems")]
    TooManyItems,
    /// More than one field matched the secret reference query.
    #[serde(rename = "tooManyMatchingFields")]
    TooManyMatchingFields,
    /// No section matched the provided section identifier.
    #[serde(rename = "noMatchingSections")]
    NoMatchingSections,
    /// Incompatible TOTP query parameter for this field.
    #[serde(rename = "incompatibleTOTPQueryParameterField")]
    IncompatibleTotpQueryParameterField,
    /// Failed to compute a TOTP code.
    #[serde(rename = "unableToGenerateTotpCode")]
    UnableToGenerateTotpCode(String),
    /// SSH key metadata attributes were not found on the field.
    #[serde(rename = "sSHKeyMetadataNotFound")]
    SshKeyMetadataNotFound,
    /// Unsupported file format (only text files are supported via secret references).
    #[serde(rename = "unsupportedFileFormat")]
    UnsupportedFileFormat,
    /// Attempted to format a non-private-key field as an SSH private key.
    #[serde(rename = "incompatibleSshKeyQueryParameterField")]
    IncompatibleSshKeyQueryParameterField,
    /// Could not parse the SSH private key string.
    #[serde(rename = "unableToParsePrivateKey")]
    UnableToParsePrivateKey,
    /// Could not format the private key into OpenSSH format.
    #[serde(rename = "unableToFormatPrivateKeyToOpenSsh")]
    UnableToFormatPrivateKeyToOpenSsh,
    /// Other resolution error.
    #[serde(rename = "other")]
    Other,
}

impl std::fmt::Debug for ResolveReferenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parsing(_) => f.debug_tuple("Parsing").field(&"[REDACTED]").finish(),
            Self::FieldNotFound => f.write_str("FieldNotFound"),
            Self::VaultNotFound => f.write_str("VaultNotFound"),
            Self::TooManyVaults => f.write_str("TooManyVaults"),
            Self::ItemNotFound => f.write_str("ItemNotFound"),
            Self::TooManyItems => f.write_str("TooManyItems"),
            Self::TooManyMatchingFields => f.write_str("TooManyMatchingFields"),
            Self::NoMatchingSections => f.write_str("NoMatchingSections"),
            Self::IncompatibleTotpQueryParameterField => {
                f.write_str("IncompatibleTotpQueryParameterField")
            }
            Self::UnableToGenerateTotpCode(_) => f
                .debug_tuple("UnableToGenerateTotpCode")
                .field(&"[REDACTED]")
                .finish(),
            Self::SshKeyMetadataNotFound => f.write_str("SshKeyMetadataNotFound"),
            Self::UnsupportedFileFormat => f.write_str("UnsupportedFileFormat"),
            Self::IncompatibleSshKeyQueryParameterField => {
                f.write_str("IncompatibleSshKeyQueryParameterField")
            }
            Self::UnableToParsePrivateKey => f.write_str("UnableToParsePrivateKey"),
            Self::UnableToFormatPrivateKeyToOpenSsh => {
                f.write_str("UnableToFormatPrivateKeyToOpenSsh")
            }
            Self::Other => f.write_str("Other"),
        }
    }
}

/// Result of resolving multiple secret references in one call.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveAllResponse {
    /// Individual results keyed by secret reference URI.
    pub individual_responses: HashMap<String, Response<ResolvedReference, ResolveReferenceError>>,
}

impl std::fmt::Debug for ResolveAllResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolveAllResponse")
            .field("count", &self.individual_responses.len())
            .finish()
    }
}

/// Recipe describing how to generate a password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "parameters")]
pub enum PasswordRecipe {
    /// A memorable word- or syllable-based password.
    Memorable {
        /// Separator placed between chunks.
        #[serde(rename = "separatorType")]
        separator_type: SeparatorType,
        /// Whether to capitalize one randomly selected chunk.
        capitalize: bool,
        /// Word list used to construct chunks.
        #[serde(rename = "wordListType")]
        word_list_type: WordListType,
        /// Number of words or syllables.
        #[serde(rename = "wordCount")]
        word_count: u32,
    },
    /// A numeric PIN code.
    Pin {
        /// Number of digits in the PIN.
        length: u32,
    },
    /// A random character password.
    Random {
        /// Include at least one digit.
        #[serde(rename = "includeDigits")]
        include_digits: bool,
        /// Include at least one symbol.
        #[serde(rename = "includeSymbols")]
        include_symbols: bool,
        /// Total length of the password.
        length: u32,
    },
}

/// Separator used between chunks in a memorable password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SeparatorType {
    /// Randomly selected digits.
    Digits,
    /// Randomly selected digits and symbols.
    DigitsAndSymbols,
    /// Space characters.
    Spaces,
    /// Hyphens (`-`).
    Hyphens,
    /// Underscores (`_`).
    Underscores,
    /// Periods (`.`).
    Periods,
    /// Commas (`,`).
    Commas,
}

/// Word list used to construct memorable passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WordListType {
    /// Agile full-word list.
    FullWords,
    /// English-like syllables.
    Syllables,
    /// Random three-letter sequences.
    ThreeLetters,
}
