//! Vault management and vault permission operations.

use serde_json::Value;

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::types::{
    GroupAccess, GroupVaultAccess, Vault, VaultCreateParams, VaultGetParams, VaultListParams,
    VaultOverview, VaultUpdateParams,
};

/// Client for operations on 1Password vaults.
pub struct VaultsClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> VaultsClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Creates a new user vault.
    pub fn create(&self, create_params: &VaultCreateParams) -> Result<Vault> {
        self.inner.invoke_json(
            "VaultsCreate",
            params([("params", serde_json::to_value(create_params)?)]),
        )
    }

    /// Lists vaults accessible to the authenticated client.
    pub fn list(&self, list_params: Option<&VaultListParams>) -> Result<Vec<VaultOverview>> {
        let encoded = match list_params {
            Some(p) => serde_json::to_value(p)?,
            None => Value::Null,
        };
        self.inner
            .invoke_json("VaultsList", params([("params", encoded)]))
    }

    /// Retrieves summary metadata for a vault by ID.
    pub fn get_overview(&self, vault_id: &str) -> Result<VaultOverview> {
        self.inner.invoke_json(
            "VaultsGetOverview",
            params([("vault_id", Value::String(vault_id.to_owned()))]),
        )
    }

    /// Retrieves detailed vault information by vault ID and query parameters.
    pub fn get(&self, vault_id: &str, vault_params: &VaultGetParams) -> Result<Vault> {
        self.inner.invoke_json(
            "VaultsGet",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("vault_params", serde_json::to_value(vault_params)?),
            ]),
        )
    }

    /// Updates a vault's title and/or description.
    pub fn update(&self, vault_id: &str, update_params: &VaultUpdateParams) -> Result<Vault> {
        self.inner.invoke_json(
            "VaultsUpdate",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("params", serde_json::to_value(update_params)?),
            ]),
        )
    }

    /// Deletes a vault by ID.
    pub fn delete(&self, vault_id: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "VaultsDelete",
            params([("vault_id", Value::String(vault_id.to_owned()))]),
        )?;
        Ok(())
    }

    /// Grants group permissions on a vault.
    pub fn grant_group_permissions(
        &self,
        vault_id: &str,
        group_permissions_list: &[GroupAccess],
    ) -> Result<()> {
        let _ = self.inner.invoke(
            "VaultsGrantGroupPermissions",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                (
                    "group_permissions_list",
                    serde_json::to_value(group_permissions_list)?,
                ),
            ]),
        )?;
        Ok(())
    }

    /// Updates group permissions across one or more vaults.
    pub fn update_group_permissions(
        &self,
        group_permissions_list: &[GroupVaultAccess],
    ) -> Result<()> {
        let _ = self.inner.invoke(
            "VaultsUpdateGroupPermissions",
            params([(
                "group_permissions_list",
                serde_json::to_value(group_permissions_list)?,
            )]),
        )?;
        Ok(())
    }

    /// Revokes a group's permissions on a vault.
    pub fn revoke_group_permissions(&self, vault_id: &str, group_id: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "VaultsRevokeGroupPermissions",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("group_id", Value::String(group_id.to_owned())),
            ]),
        )?;
        Ok(())
    }
}
