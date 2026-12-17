//! Secrets resolution and standalone secret utilities.

use serde_json::{Value, json};

use crate::core::extism_core::get_extism_core;
use crate::core::{InnerClient, Invocation, InvokeConfig, Parameters, params};
use crate::errors::Result;
use crate::types::{GeneratePasswordResponse, PasswordRecipe, ResolveAllResponse};

/// Client for resolving `op://` secret references.
pub struct SecretsClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> SecretsClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Resolves a single `op://<vault>/<item>[/<section>]/<field>` secret reference.
    pub fn resolve(&self, secret_reference: &str) -> Result<String> {
        self.inner.invoke_json(
            "SecretsResolve",
            params([(
                "secret_reference",
                Value::String(secret_reference.to_owned()),
            )]),
        )
    }

    /// Resolves multiple secret references in one call, returning per-reference results.
    pub fn resolve_all(&self, secret_references: &[impl AsRef<str>]) -> Result<ResolveAllResponse> {
        let refs: Vec<&str> = secret_references.iter().map(AsRef::as_ref).collect();
        self.inner.invoke_json(
            "SecretsResolveAll",
            params([("secret_references", json!(refs))]),
        )
    }
}

/// Stateless secret helpers that run locally inside `core.wasm` without a client.
pub struct Secrets;

impl Secrets {
    /// Validates that a secret reference URI has valid `op://` syntax.
    pub fn validate_secret_reference(secret_reference: &str) -> Result<()> {
        let core = get_extism_core()?;
        let _ = core.invoke(&InvokeConfig {
            invocation: Invocation {
                client_id: None,
                parameters: Parameters {
                    name: "ValidateSecretReference".to_owned(),
                    parameters: params([(
                        "secret_reference",
                        Value::String(secret_reference.to_owned()),
                    )]),
                },
            },
        })?;
        Ok(())
    }

    /// Generates a password locally using 1Password's password generator recipe.
    pub fn generate_password(recipe: &PasswordRecipe) -> Result<GeneratePasswordResponse> {
        let core = get_extism_core()?;
        let raw = core.invoke(&InvokeConfig {
            invocation: Invocation {
                client_id: None,
                parameters: Parameters {
                    name: "GeneratePassword".to_owned(),
                    parameters: params([("recipe", serde_json::to_value(recipe)?)]),
                },
            },
        })?;
        Ok(serde_json::from_str(&raw)?)
    }
}
