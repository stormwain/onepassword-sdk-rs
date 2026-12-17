//! Types for 1Password Environments and Environment secrets.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A 1Password Environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    /// The Environment's UUID.
    pub id: String,
    /// The Environment's name.
    pub name: String,
    /// The content version number.
    pub content_version: u32,
    /// The UTC date and time the Environment was created.
    pub created_at: DateTime<Utc>,
    /// The UTC date and time the Environment was last updated.
    pub updated_at: DateTime<Utc>,
}

/// A single secret from a 1Password Environment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSecret {
    /// The secret's name.
    pub name: String,
    /// The secret's value.
    pub value: String,
    /// Whether the secret's value is concealed.
    pub concealed: bool,
}

impl std::fmt::Debug for EnvironmentSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentSecret")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("concealed", &self.concealed)
            .finish()
    }
}

/// One environment variable resolved by the credential broker.
///
/// Used by [`GetVariablesResponse`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentVariable {
    /// The environment variable's name.
    pub name: String,
    /// The environment variable's value.
    pub value: String,
    /// Whether the environment variable is masked.
    pub masked: bool,
}

impl std::fmt::Debug for EnvironmentVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentVariable")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("masked", &self.masked)
            .finish()
    }
}

/// Response containing all environment variables from an Environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetVariablesResponse {
    /// List of environment variables.
    pub variables: Vec<EnvironmentVariable>,
}

/// Input for creating a new secret in a 1Password Environment.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateEnvironmentSecretInput {
    /// The secret's name. Must match `[a-zA-Z_][a-zA-Z0-9_]*`.
    pub name: String,
    /// The secret's value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Whether the secret's value is concealed. Defaults to `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concealed: Option<bool>,
}

impl std::fmt::Debug for CreateEnvironmentSecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateEnvironmentSecretInput")
            .field("name", &self.name)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("concealed", &self.concealed)
            .finish()
    }
}

/// Changes to apply to a secret in a 1Password Environment.
///
/// Fields left as `None` are unchanged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditEnvironmentSecretInput {
    /// The secret's new name. Must match `[a-zA-Z_][a-zA-Z0-9_]*`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The secret's new value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Whether the secret's value is concealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concealed: Option<bool>,
}

impl std::fmt::Debug for EditEnvironmentSecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EditEnvironmentSecretInput")
            .field("name", &self.name)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("concealed", &self.concealed)
            .finish()
    }
}
