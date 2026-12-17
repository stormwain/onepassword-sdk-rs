//! 1Password Environments and Environment secret operations.

use serde_json::{Map, Value};

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::types::{
    CreateEnvironmentSecretInput, EditEnvironmentSecretInput, Environment, EnvironmentSecret,
    GetVariablesResponse,
};

/// Client for operations on 1Password Environments and the secrets inside them.
pub struct EnvironmentsClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> EnvironmentsClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Gets environment variables belonging to an Environment.
    #[deprecated(since = "0.5.0", note = "use `list_secrets` instead")]
    pub fn get_variables(&self, environment_id: &str) -> Result<GetVariablesResponse> {
        self.inner.invoke_json(
            "EnvironmentsGetVariables",
            params([("environment_id", Value::String(environment_id.to_owned()))]),
        )
    }

    /// Creates a new Environment.
    pub fn create(&self, environment_name: &str) -> Result<Environment> {
        self.inner.invoke_json(
            "EnvironmentsCreate",
            params([(
                "environment_name",
                Value::String(environment_name.to_owned()),
            )]),
        )
    }

    /// Gets an Environment by name or ID.
    pub fn get(&self, environment_name_id: &str) -> Result<Environment> {
        self.inner.invoke_json(
            "EnvironmentsGet",
            params([(
                "environment_name_id",
                Value::String(environment_name_id.to_owned()),
            )]),
        )
    }

    /// Lists all accessible Environments.
    pub fn list(&self) -> Result<Vec<Environment>> {
        self.inner.invoke_json("EnvironmentsList", Map::new())
    }

    /// Renames an existing Environment.
    pub fn edit(&self, environment_name_id: &str, name: &str) -> Result<Environment> {
        self.inner.invoke_json(
            "EnvironmentsEdit",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("name", Value::String(name.to_owned())),
            ]),
        )
    }

    /// Deletes an Environment by name or ID.
    pub fn delete(&self, environment_name_id: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "EnvironmentsDelete",
            params([(
                "environment_name_id",
                Value::String(environment_name_id.to_owned()),
            )]),
        )?;
        Ok(())
    }

    /// Gets a single secret from an Environment.
    ///
    /// When `reveal` is `false`, concealed values are withheld.
    pub fn get_secret(
        &self,
        environment_name_id: &str,
        secret_name: &str,
        reveal: bool,
    ) -> Result<EnvironmentSecret> {
        self.inner.invoke_json(
            "EnvironmentsGetSecret",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("secret_name", Value::String(secret_name.to_owned())),
                ("reveal", Value::Bool(reveal)),
            ]),
        )
    }

    /// Lists all secrets in an Environment.
    ///
    /// When `reveal` is `false`, concealed values are withheld.
    pub fn list_secrets(
        &self,
        environment_name_id: &str,
        reveal: bool,
    ) -> Result<Vec<EnvironmentSecret>> {
        self.inner.invoke_json(
            "EnvironmentsListSecrets",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("reveal", Value::Bool(reveal)),
            ]),
        )
    }

    /// Creates a secret in an Environment.
    pub fn create_secret(
        &self,
        environment_name_id: &str,
        input: &CreateEnvironmentSecretInput,
    ) -> Result<EnvironmentSecret> {
        self.inner.invoke_json(
            "EnvironmentsCreateSecret",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("input", serde_json::to_value(input)?),
            ]),
        )
    }

    /// Edits a single secret in an Environment.
    pub fn edit_secret(
        &self,
        environment_name_id: &str,
        secret_name: &str,
        input: &EditEnvironmentSecretInput,
    ) -> Result<EnvironmentSecret> {
        self.inner.invoke_json(
            "EnvironmentsEditSecret",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("secret_name", Value::String(secret_name.to_owned())),
                ("input", serde_json::to_value(input)?),
            ]),
        )
    }

    /// Deletes a single secret from an Environment.
    pub fn delete_secret(&self, environment_name_id: &str, secret_name: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "EnvironmentsDeleteSecret",
            params([
                (
                    "environment_name_id",
                    Value::String(environment_name_id.to_owned()),
                ),
                ("secret_name", Value::String(secret_name.to_owned())),
            ]),
        )?;
        Ok(())
    }
}
