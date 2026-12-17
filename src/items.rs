//! Item CRUD, batch operations, and item sub-APIs.

use serde_json::{Value, json};

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::items_files::ItemsFilesClient;
use crate::items_shares::ItemsSharesClient;
use crate::types::{
    Item, ItemCreateParams, ItemListFilter, ItemOverview, ItemsDeleteAllResponse,
    ItemsGetAllResponse, ItemsUpdateAllResponse,
};

/// Client for operations on 1Password items.
pub struct ItemsClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> ItemsClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Accesses item file and document operations.
    pub fn files(&self) -> ItemsFilesClient<'a> {
        ItemsFilesClient::new(self.inner)
    }

    /// Accesses item sharing operations.
    pub fn shares(&self) -> ItemsSharesClient<'a> {
        ItemsSharesClient::new(self.inner)
    }

    /// Creates a new item.
    pub fn create(&self, create_params: &ItemCreateParams) -> Result<Item> {
        self.inner.invoke_json(
            "ItemsCreate",
            params([("params", serde_json::to_value(create_params)?)]),
        )
    }

    /// Creates multiple items in batch within a single vault.
    pub fn create_all(
        &self,
        vault_id: &str,
        create_params: &[ItemCreateParams],
    ) -> Result<ItemsUpdateAllResponse> {
        self.inner.invoke_json(
            "ItemsCreateAll",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("params", serde_json::to_value(create_params)?),
            ]),
        )
    }

    /// Retrieves an item by vault ID and item ID.
    pub fn get(&self, vault_id: &str, item_id: &str) -> Result<Item> {
        self.inner.invoke_json(
            "ItemsGet",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_id", Value::String(item_id.to_owned())),
            ]),
        )
    }

    /// Retrieves multiple items in batch within a single vault.
    pub fn get_all(
        &self,
        vault_id: &str,
        item_ids: &[impl AsRef<str>],
    ) -> Result<ItemsGetAllResponse> {
        let ids: Vec<&str> = item_ids.iter().map(AsRef::as_ref).collect();
        self.inner.invoke_json(
            "ItemsGetAll",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_ids", json!(ids)),
            ]),
        )
    }

    /// Updates an existing item.
    pub fn put(&self, item: &Item) -> Result<Item> {
        self.inner
            .invoke_json("ItemsPut", params([("item", serde_json::to_value(item)?)]))
    }

    /// Permanently deletes an item.
    pub fn delete(&self, vault_id: &str, item_id: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "ItemsDelete",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_id", Value::String(item_id.to_owned())),
            ]),
        )?;
        Ok(())
    }

    /// Permanently deletes multiple items in batch within a single vault.
    pub fn delete_all(
        &self,
        vault_id: &str,
        item_ids: &[impl AsRef<str>],
    ) -> Result<ItemsDeleteAllResponse> {
        let ids: Vec<&str> = item_ids.iter().map(AsRef::as_ref).collect();
        self.inner.invoke_json(
            "ItemsDeleteAll",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_ids", json!(ids)),
            ]),
        )
    }

    /// Archives an item.
    pub fn archive(&self, vault_id: &str, item_id: &str) -> Result<()> {
        let _ = self.inner.invoke(
            "ItemsArchive",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_id", Value::String(item_id.to_owned())),
            ]),
        )?;
        Ok(())
    }

    /// Lists items in a vault, optionally filtered by item state.
    pub fn list(&self, vault_id: &str, filters: &[ItemListFilter]) -> Result<Vec<ItemOverview>> {
        self.inner.invoke_json(
            "ItemsList",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("filters", serde_json::to_value(filters)?),
            ]),
        )
    }
}
