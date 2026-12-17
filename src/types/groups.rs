//! Types for 1Password groups and vault access control.

use serde::{Deserialize, Serialize};

/// Type of a 1Password group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupType {
    /// The Owners group.
    Owners,
    /// The Administrators group.
    Administrators,
    /// The Recovery group containing recovery keysets.
    Recovery,
    /// The External Account Managers (EAM) group.
    ExternalAccountManagers,
    /// The Team Members group.
    TeamMembers,
    /// A custom, user-defined group.
    UserDefined,
    /// An unknown or future group type.
    #[serde(other)]
    Unsupported,
}

/// Lifecycle state of a 1Password group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupState {
    /// The group is active.
    Active,
    /// The group has been deleted.
    Deleted,
    /// An unknown or future group state.
    #[serde(other)]
    Unsupported,
}

/// Principal type that holds access to a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultAccessorType {
    /// A 1Password user.
    User,
    /// A 1Password group.
    Group,
    /// A broker accessor.
    Broker,
}

/// Vault access record for a user, group, or broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultAccess {
    /// The vault's UUID.
    pub vault_uuid: String,
    /// The accessor type.
    pub accessor_type: VaultAccessorType,
    /// The accessor's UUID.
    pub accessor_uuid: String,
    /// Bitmask of permissions granted on this vault.
    pub permissions: u32,
}

/// A 1Password group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    /// The group's ID.
    pub id: String,
    /// The group's title.
    pub title: String,
    /// The group's description.
    pub description: String,
    /// The group's type.
    pub group_type: GroupType,
    /// The group's state.
    pub state: GroupState,
    /// Vault access entries if requested via [`GroupGetParams`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_access: Option<Vec<VaultAccess>>,
}

/// A group's permissions to grant on a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupAccess {
    /// The group's ID.
    pub group_id: String,
    /// Bitmask of permissions for the vault.
    pub permissions: u32,
}

/// Query parameters for retrieving a group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupGetParams {
    /// Whether to include vault permission records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_permissions: Option<bool>,
}

/// A group's permissions on a specific vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupVaultAccess {
    /// The vault's ID.
    pub vault_id: String,
    /// The group's ID.
    pub group_id: String,
    /// Bitmask of permissions for the vault.
    pub permissions: u32,
}
