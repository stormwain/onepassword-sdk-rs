//! File attachment and document item operations.

use serde_json::Value;

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::types::base64_bytes::decode_json_bytes;
use crate::types::{DocumentCreateParams, FileAttributes, FileCreateParams, Item};

/// Client for reading, attaching, replacing, and deleting item files and documents.
pub struct ItemsFilesClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> ItemsFilesClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Attaches a file to an item.
    pub fn attach(&self, item: &Item, file_params: &FileCreateParams) -> Result<Item> {
        self.inner.invoke_json(
            "ItemsFilesAttach",
            params([
                ("item", serde_json::to_value(item)?),
                ("file_params", serde_json::to_value(file_params)?),
            ]),
        )
    }

    /// Downloads the raw binary bytes of a file or document item.
    pub fn read(&self, vault_id: &str, item_id: &str, attr: &FileAttributes) -> Result<Vec<u8>> {
        let raw = self.inner.invoke(
            "ItemsFilesRead",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_id", Value::String(item_id.to_owned())),
                ("attr", serde_json::to_value(attr)?),
            ]),
        )?;
        decode_json_bytes(&raw)
    }

    /// Deletes a file field from an item using its section and field IDs.
    pub fn delete(&self, item: &Item, section_id: &str, field_id: &str) -> Result<Item> {
        self.inner.invoke_json(
            "ItemsFilesDelete",
            params([
                ("item", serde_json::to_value(item)?),
                ("section_id", Value::String(section_id.to_owned())),
                ("field_id", Value::String(field_id.to_owned())),
            ]),
        )
    }

    /// Replaces the document file stored in a [`crate::ItemCategory::Document`] item.
    pub fn replace_document(&self, item: &Item, doc_params: &DocumentCreateParams) -> Result<Item> {
        self.inner.invoke_json(
            "ItemsFilesReplaceDocument",
            params([
                ("item", serde_json::to_value(item)?),
                ("doc_params", serde_json::to_value(doc_params)?),
            ]),
        )
    }
}
