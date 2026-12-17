//! Item sharing operations.

use serde_json::{Value, json};

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::types::{Item, ItemShareAccountPolicy, ItemShareParams, ValidRecipient};

/// Client for inspecting sharing policies and creating item share links.
pub struct ItemsSharesClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> ItemsSharesClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Retrieves the account's item-sharing policy for a given item.
    pub fn get_account_policy(
        &self,
        vault_id: &str,
        item_id: &str,
    ) -> Result<ItemShareAccountPolicy> {
        self.inner.invoke_json(
            "ItemsSharesGetAccountPolicy",
            params([
                ("vault_id", Value::String(vault_id.to_owned())),
                ("item_id", Value::String(item_id.to_owned())),
            ]),
        )
    }

    /// Validates recipient emails or domains against the account sharing policy.
    pub fn validate_recipients(
        &self,
        policy: &ItemShareAccountPolicy,
        recipients: &[impl AsRef<str>],
    ) -> Result<Vec<ValidRecipient>> {
        let list: Vec<&str> = recipients.iter().map(AsRef::as_ref).collect();
        self.inner.invoke_json(
            "ItemsSharesValidateRecipients",
            params([
                ("policy", serde_json::to_value(policy)?),
                ("recipients", json!(list)),
            ]),
        )
    }

    /// Creates a new item share link and returns its URL.
    pub fn create(
        &self,
        item: &Item,
        policy: &ItemShareAccountPolicy,
        share_params: &ItemShareParams,
    ) -> Result<String> {
        self.inner.invoke_json(
            "ItemsSharesCreate",
            params([
                ("item", serde_json::to_value(item)?),
                ("policy", serde_json::to_value(policy)?),
                ("params", serde_json::to_value(share_params)?),
            ]),
        )
    }
}
