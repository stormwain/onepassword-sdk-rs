//! Group lookup operations.

use serde_json::Value;

use crate::core::{InnerClient, params};
use crate::errors::Result;
use crate::types::{Group, GroupGetParams};

/// Client for operations on 1Password groups.
pub struct GroupsClient<'a> {
    inner: &'a InnerClient,
}

impl<'a> GroupsClient<'a> {
    pub(crate) fn new(inner: &'a InnerClient) -> Self {
        Self { inner }
    }

    /// Retrieves a group by ID and query parameters.
    pub fn get(&self, group_id: &str, group_params: &GroupGetParams) -> Result<Group> {
        self.inner.invoke_json(
            "GroupsGet",
            params([
                ("group_id", Value::String(group_id.to_owned())),
                ("group_params", serde_json::to_value(group_params)?),
            ]),
        )
    }
}
