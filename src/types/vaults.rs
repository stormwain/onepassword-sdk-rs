//! Types for 1Password vaults and vault permission bitmasks.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::groups::VaultAccess;

/// Vault permission bitmask constants.
pub mod permissions {
    /// No vault permissions.
    pub const NO_ACCESS: u32 = 0;
    /// Recover vault access.
    pub const RECOVER_VAULT: u32 = 1;
    /// Manage vault settings and permissions.
    pub const MANAGE_VAULT: u32 = 2;
    /// Reveal item passwords and concealed values.
    pub const REVEAL_ITEM_PASSWORD: u32 = 16;
    /// View items in the vault.
    pub const READ_ITEMS: u32 = 32;
    /// Edit items in the vault.
    pub const UPDATE_ITEMS: u32 = 64;
    /// Create new items in the vault.
    pub const CREATE_ITEMS: u32 = 128;
    /// Archive items in the vault.
    pub const ARCHIVE_ITEMS: u32 = 256;
    /// Permanently delete items in the vault.
    pub const DELETE_ITEMS: u32 = 512;
    /// View and restore item history.
    pub const UPDATE_ITEM_HISTORY: u32 = 1024;
    /// Share items externally.
    pub const SEND_ITEMS: u32 = 1_048_576;
    /// Import items into the vault.
    pub const IMPORT_ITEMS: u32 = 2_097_152;
    /// Export items from the vault.
    pub const EXPORT_ITEMS: u32 = 4_194_304;
    /// Print items from the vault.
    pub const PRINT_ITEMS: u32 = 8_388_608;
}

/// Type of a 1Password vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultType {
    /// Personal / Private vault.
    Personal,
    /// Shared / Everyone vault.
    Everyone,
    /// Transfer vault.
    Transfer,
    /// User-created shared vault.
    UserCreated,
    /// An unknown or future vault type.
    #[serde(other)]
    Unsupported,
}

/// Detailed vault metadata together with optional access records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vault {
    /// The vault's ID.
    pub id: String,
    /// The vault's title.
    pub title: String,
    /// The vault's description.
    pub description: String,
    /// The vault's type.
    pub vault_type: VaultType,
    /// Number of active items in the vault.
    pub active_item_count: u32,
    /// Content version incremented when items change.
    pub content_version: u32,
    /// Attribute version incremented when vault metadata changes.
    pub attribute_version: u32,
    /// Access entries if requested via [`VaultGetParams`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Vec<VaultAccess>>,
}

/// Parameters for creating a new user vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultCreateParams {
    /// The title for the new vault.
    pub title: String,
    /// Optional description for the new vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether administrators should automatically receive access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_admins_access: Option<bool>,
}

/// Query parameters for retrieving a vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultGetParams {
    /// Whether to include vault accessor permissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accessors: Option<bool>,
}

/// Query parameters for listing vaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultListParams {
    /// Whether to decrypt vault details when listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypt_details: Option<bool>,
}

/// Summary metadata for a 1Password vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultOverview {
    /// The vault's ID.
    pub id: String,
    /// The vault's title.
    pub title: String,
    /// The vault's description.
    pub description: String,
    /// The vault's type.
    pub vault_type: VaultType,
    /// Number of active items in the vault.
    pub active_item_count: u32,
    /// Content version incremented when items change.
    pub content_version: u32,
    /// Attribute version incremented when vault metadata changes.
    pub attribute_version: u32,
    /// The UTC timestamp when the vault was created.
    pub created_at: DateTime<Utc>,
    /// The UTC timestamp when the vault was last updated.
    pub updated_at: DateTime<Utc>,
}

/// Parameters for updating an existing vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultUpdateParams {
    /// New title for the vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// New description for the vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}
