//! Wire and domain types shared across the 1Password SDK APIs.

pub(crate) mod base64_bytes;
mod environments;
mod groups;
mod items;
mod secrets;
mod vaults;

pub use environments::{
    CreateEnvironmentSecretInput, EditEnvironmentSecretInput, Environment, EnvironmentSecret,
    EnvironmentVariable, GetVariablesResponse,
};
pub use groups::{
    Group, GroupAccess, GroupGetParams, GroupState, GroupType, GroupVaultAccess, VaultAccess,
    VaultAccessorType,
};
pub use items::{
    AddressFieldDetails, AllowedRecipientType, AllowedType, AutofillBehavior, DocumentCreateParams,
    FileAttributes, FileCreateParams, Item, ItemCategory, ItemCreateParams, ItemField,
    ItemFieldDetails, ItemFieldType, ItemFile, ItemListFilter, ItemOverview, ItemSection,
    ItemShareAccountPolicy, ItemShareDuration, ItemShareFiles, ItemShareParams, ItemState,
    ItemUpdateFailureReason, ItemsDeleteAllResponse, ItemsGetAllError, ItemsGetAllResponse,
    ItemsUpdateAllResponse, OtpFieldDetails, Response, SshKeyAttributes, ValidRecipient, Website,
};
pub use secrets::{
    GeneratePasswordResponse, PasswordRecipe, ResolveAllResponse, ResolveReferenceError,
    ResolvedReference, SeparatorType, WordListType,
};
pub use vaults::{
    Vault, VaultCreateParams, VaultGetParams, VaultListParams, VaultOverview, VaultType,
    VaultUpdateParams, permissions,
};
