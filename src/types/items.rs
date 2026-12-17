//! Types for 1Password items, fields, files, documents, and item sharing.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::base64_bytes;

/// Generic per-element response returned by batch operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response<T, E> {
    /// Present when the element operation succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<T>,
    /// Present when the element operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<E>,
}

/// Category of a 1Password item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemCategory {
    /// Login item.
    Login,
    /// Secure Note item.
    SecureNote,
    /// Credit Card item.
    CreditCard,
    /// Crypto Wallet item.
    CryptoWallet,
    /// Identity item.
    Identity,
    /// Password item.
    Password,
    /// Document item.
    Document,
    /// API Credentials item.
    ApiCredentials,
    /// Bank Account item.
    BankAccount,
    /// Database item.
    Database,
    /// Driver License item.
    DriverLicense,
    /// Email Account item.
    Email,
    /// Medical Record item.
    MedicalRecord,
    /// Membership item.
    Membership,
    /// Outdoor License item.
    OutdoorLicense,
    /// Passport item.
    Passport,
    /// Reward Program item.
    Rewards,
    /// Wireless Router item.
    Router,
    /// Server item.
    Server,
    /// SSH Key item.
    SshKey,
    /// Social Security Number item.
    SocialSecurityNumber,
    /// Software License item.
    SoftwareLicense,
    /// Person item.
    Person,
    /// An unknown or future item category.
    #[serde(other)]
    Unsupported,
}

/// Field type inside a 1Password item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemFieldType {
    /// Plain text field.
    Text,
    /// Concealed (password/secret) field.
    Concealed,
    /// Credit card type field.
    CreditCardType,
    /// Credit card number field.
    CreditCardNumber,
    /// Phone number field.
    Phone,
    /// URL field.
    Url,
    /// Time-based one-time password field.
    Totp,
    /// Email address field.
    Email,
    /// Reference to another item.
    Reference,
    /// SSH key field.
    SshKey,
    /// Menu selection field.
    Menu,
    /// Month and year (`MM/YY`) field.
    MonthYear,
    /// Street address field.
    Address,
    /// Date field.
    Date,
    /// An unknown or future field type.
    #[serde(other)]
    Unsupported,
}

/// Additional attributes for OTP fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpFieldDetails {
    /// The computed OTP code, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Error message if the OTP code could not be computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl std::fmt::Debug for OtpFieldDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpFieldDetails")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "error_message",
                &self.error_message.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Computed SSH key attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyAttributes {
    /// The public part of the SSH key.
    pub public_key: String,
    /// The SSH key fingerprint.
    pub fingerprint: String,
    /// The key type (e.g. `"Ed25519"` or `"RSA, 4096-bit"`).
    pub key_type: String,
}

/// Structured address components for an address field.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressFieldDetails {
    /// Street address.
    pub street: String,
    /// City name.
    pub city: String,
    /// Country name.
    pub country: String,
    /// Postal or ZIP code.
    pub zip: String,
    /// State or province.
    pub state: String,
}

impl std::fmt::Debug for AddressFieldDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddressFieldDetails")
            .field("street", &"[REDACTED]")
            .field("city", &"[REDACTED]")
            .field("country", &"[REDACTED]")
            .field("zip", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

/// Field-type-specific metadata attached to an [`ItemField`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "content")]
pub enum ItemFieldDetails {
    /// Computed OTP code and status.
    Otp(OtpFieldDetails),
    /// Computed SSH key metadata.
    SshKey(Option<SshKeyAttributes>),
    /// Structured address details.
    Address(Option<AddressFieldDetails>),
}

/// A field within a 1Password item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemField {
    /// The field's ID.
    pub id: String,
    /// The field's title (label).
    pub title: String,
    /// Optional ID of the section containing this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_id: Option<String>,
    /// The field's type.
    pub field_type: ItemFieldType,
    /// The field's value.
    pub value: String,
    /// Optional type-specific metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<ItemFieldDetails>,
}

impl std::fmt::Debug for ItemField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemField")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("section_id", &self.section_id)
            .field("field_type", &self.field_type)
            .field("value", &"[REDACTED]")
            .field("details", &self.details.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// A section grouping multiple fields inside an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSection {
    /// The section's unique ID.
    pub id: String,
    /// The section's display title.
    pub title: String,
}

/// Controls autofill matching behavior for a website on an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutofillBehavior {
    /// Autofill on any page under the website, including subdomains.
    AnywhereOnWebsite,
    /// Autofill only when hostname and port match exactly.
    ExactDomain,
    /// Never autofill on this website.
    Never,
}

/// A website entry associated with a Login or Password item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Website {
    /// The website URL.
    pub url: String,
    /// Display label for the website.
    pub label: String,
    /// Autofill matching behavior.
    pub autofill_behavior: AutofillBehavior,
}

impl std::fmt::Debug for Website {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Website")
            .field("url", &"[REDACTED]")
            .field("label", &self.label)
            .field("autofill_behavior", &self.autofill_behavior)
            .finish()
    }
}

/// Metadata describing a file stored on an item or document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttributes {
    /// File name.
    pub name: String,
    /// Server-assigned file ID.
    pub id: String,
    /// File size in bytes.
    pub size: u32,
}

/// Parameters for creating a standalone document file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentCreateParams {
    /// File name.
    pub name: String,
    /// Raw binary content of the document.
    #[serde(with = "base64_bytes")]
    pub content: Vec<u8>,
}

impl std::fmt::Debug for DocumentCreateParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentCreateParams")
            .field("name", &self.name)
            .field("content_len", &self.content.len())
            .finish()
    }
}

/// Parameters for attaching a file to a specific item section and field.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCreateParams {
    /// File name.
    pub name: String,
    /// Raw binary content of the file.
    #[serde(with = "base64_bytes")]
    pub content: Vec<u8>,
    /// Target section ID.
    pub section_id: String,
    /// Target field ID.
    pub field_id: String,
}

impl std::fmt::Debug for FileCreateParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileCreateParams")
            .field("name", &self.name)
            .field("content_len", &self.content.len())
            .field("section_id", &self.section_id)
            .field("field_id", &self.field_id)
            .finish()
    }
}

/// A file field stored on an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemFile {
    /// File attributes.
    pub attributes: FileAttributes,
    /// Section ID holding the file.
    pub section_id: String,
    /// Field ID holding the file.
    pub field_id: String,
}

/// An active 1Password item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    /// The item's ID.
    pub id: String,
    /// The item's title.
    pub title: String,
    /// The item's category.
    pub category: ItemCategory,
    /// The vault ID where the item is stored.
    pub vault_id: String,
    /// The item's fields.
    #[serde(default)]
    pub fields: Vec<ItemField>,
    /// The item's sections.
    #[serde(default)]
    pub sections: Vec<ItemSection>,
    /// Notes associated with the item.
    #[serde(default)]
    pub notes: String,
    /// Tags associated with the item.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Websites associated with the item.
    #[serde(default)]
    pub websites: Vec<Website>,
    /// Current item version.
    pub version: u32,
    /// File attachments stored as fields.
    #[serde(default)]
    pub files: Vec<ItemFile>,
    /// Document metadata for [`ItemCategory::Document`] items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<FileAttributes>,
    /// UTC timestamp when the item was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when the item was last updated.
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let notes_display = if self.notes.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("category", &self.category)
            .field("vault_id", &self.vault_id)
            .field("fields", &self.fields)
            .field("sections", &self.sections)
            .field("notes", &notes_display)
            .field("tags", &self.tags)
            .field("websites", &self.websites)
            .field("version", &self.version)
            .field("files", &self.files)
            .field("document", &self.document)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Parameters for creating a new 1Password item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemCreateParams {
    /// The item's category.
    pub category: ItemCategory,
    /// The target vault ID.
    pub vault_id: String,
    /// The item's title.
    pub title: String,
    /// Fields to populate on the item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ItemField>,
    /// Sections to create on the item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<ItemSection>,
    /// Optional notes text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Optional tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional websites.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub websites: Vec<Website>,
    /// Optional file attachments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileCreateParams>,
    /// Document payload for [`ItemCategory::Document`] items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<DocumentCreateParams>,
}

impl std::fmt::Debug for ItemCreateParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemCreateParams")
            .field("category", &self.category)
            .field("vault_id", &self.vault_id)
            .field("title", &self.title)
            .field("fields", &self.fields)
            .field("sections", &self.sections)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("tags", &self.tags)
            .field("websites", &self.websites)
            .field("files", &self.files)
            .field("document", &self.document)
            .finish()
    }
}

/// Lifecycle state of a 1Password item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemState {
    /// The item is active.
    Active,
    /// The item is archived.
    Archived,
}

/// Summary metadata for a 1Password item returned by list operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemOverview {
    /// The item's ID.
    pub id: String,
    /// The item's title.
    pub title: String,
    /// The item's category.
    pub category: ItemCategory,
    /// The vault ID where the item is stored.
    pub vault_id: String,
    /// Websites associated with the item.
    #[serde(default)]
    pub websites: Vec<Website>,
    /// Tags associated with the item.
    #[serde(default)]
    pub tags: Vec<String>,
    /// UTC timestamp when the item was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when the item was last updated.
    pub updated_at: DateTime<Utc>,
    /// Whether the item is active or archived.
    pub state: ItemState,
}

/// Filter applied when listing items in a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "content")]
pub enum ItemListFilter {
    /// Filter items by active and/or archived state.
    ByState {
        /// Include active items.
        active: bool,
        /// Include archived items.
        archived: bool,
    },
}

/// Valid durations for an item sharing link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemShareDuration {
    /// Expire after one hour.
    OneHour,
    /// Expire after one day.
    OneDay,
    /// Expire after seven days.
    SevenDays,
    /// Expire after fourteen days.
    FourteenDays,
    /// Expire after thirty days.
    ThirtyDays,
}

/// Allowed item share link types under account policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedType {
    /// Share only with authenticated recipients.
    Authenticated,
    /// Share publicly with anyone who has the link.
    Public,
}

/// Allowed recipient types for authenticated item shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedRecipientType {
    /// Individual email address.
    Email,
    /// Entire email domain.
    Domain,
}

/// File-sharing policy for item shares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemShareFiles {
    /// Whether files may be included in item shares.
    pub allowed: bool,
    /// Maximum encrypted size in bytes for an included file.
    pub max_size: u32,
    /// Allowed sharing types for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_types: Option<Vec<AllowedType>>,
    /// Allowed recipient types for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_recipient_types: Option<Vec<AllowedRecipientType>>,
    /// Maximum allowed share duration for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_expiry: Option<ItemShareDuration>,
    /// Default share duration for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_expiry: Option<ItemShareDuration>,
    /// Maximum allowed view count (`None` means unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_views: Option<u32>,
}

/// Account-level item sharing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemShareAccountPolicy {
    /// Maximum allowed share duration.
    pub max_expiry: ItemShareDuration,
    /// Default share duration.
    pub default_expiry: ItemShareDuration,
    /// Maximum allowed view count (`None` means unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_views: Option<u32>,
    /// Allowed sharing types.
    pub allowed_types: Vec<AllowedType>,
    /// Allowed recipient types.
    pub allowed_recipient_types: Vec<AllowedRecipientType>,
    /// File-sharing policy.
    pub files: ItemShareFiles,
}

/// A validated recipient for an item share link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "parameters")]
pub enum ValidRecipient {
    /// An exact email address.
    Email {
        /// Recipient email address.
        email: String,
    },
    /// Any email address in the given domain.
    Domain {
        /// Recipient email domain.
        domain: String,
    },
}

/// Configuration options for creating an item share link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemShareParams {
    /// Validated recipients (`empty` creates a public link if allowed by policy).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipients: Vec<ValidRecipient>,
    /// Share expiration duration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<ItemShareDuration>,
    /// Whether the link can only be viewed once per recipient.
    pub one_time_only: bool,
}

/// Per-item failure reason for batch create/update/delete operations.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "message", rename_all = "camelCase")]
pub enum ItemUpdateFailureReason {
    /// Validation error on user input.
    ItemValidationError(String),
    /// Insufficient permissions on the vault.
    ItemStatusPermissionError,
    /// Item version mismatch.
    ItemStatusIncorrectItemVersion,
    /// Referenced file was not found.
    ItemStatusFileNotFound,
    /// Request exceeded the server size limit.
    ItemStatusTooBig,
    /// Item was not found.
    ItemNotFound,
    /// Internal server or SDK error.
    Internal(String),
}

impl std::fmt::Debug for ItemUpdateFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ItemValidationError(_) => f
                .debug_tuple("ItemValidationError")
                .field(&"[REDACTED]")
                .finish(),
            Self::ItemStatusPermissionError => f.write_str("ItemStatusPermissionError"),
            Self::ItemStatusIncorrectItemVersion => f.write_str("ItemStatusIncorrectItemVersion"),
            Self::ItemStatusFileNotFound => f.write_str("ItemStatusFileNotFound"),
            Self::ItemStatusTooBig => f.write_str("ItemStatusTooBig"),
            Self::ItemNotFound => f.write_str("ItemNotFound"),
            Self::Internal(_) => f.debug_tuple("Internal").field(&"[REDACTED]").finish(),
        }
    }
}

/// Result of deleting items in batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemsDeleteAllResponse {
    /// Per-item results keyed by item ID.
    pub individual_responses: HashMap<String, Response<(), ItemUpdateFailureReason>>,
}

/// Per-item error returned by batch item retrieval.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "message", rename_all = "camelCase")]
pub enum ItemsGetAllError {
    /// The item was not found.
    ItemNotFound,
    /// An internal error occurred.
    Internal(String),
}

impl std::fmt::Debug for ItemsGetAllError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ItemNotFound => f.write_str("ItemNotFound"),
            Self::Internal(_) => f.debug_tuple("Internal").field(&"[REDACTED]").finish(),
        }
    }
}

/// Result of retrieving items in batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemsGetAllResponse {
    /// Individual item responses in request order.
    pub individual_responses: Vec<Response<Item, ItemsGetAllError>>,
}

/// Result of creating items in batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemsUpdateAllResponse {
    /// Individual item responses in request order.
    pub individual_responses: Vec<Response<Item, ItemUpdateFailureReason>>,
}
