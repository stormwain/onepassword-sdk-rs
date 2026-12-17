//! 1Password SDK client and builder.

use std::fmt;
use std::sync::Arc;

use crate::core::extism_core::get_extism_core;
use crate::core::{ClientConfig, CoreWrapper, InnerClient};
use crate::environments::EnvironmentsClient;
use crate::errors::{Error, Result};
use crate::groups::GroupsClient;
use crate::items::ItemsClient;
use crate::secrets::SecretsClient;
use crate::vaults::VaultsClient;

/// Default integration name when none is explicitly configured.
pub const DEFAULT_INTEGRATION_NAME: &str = "Unknown";

/// Default integration version when none is explicitly configured.
pub const DEFAULT_INTEGRATION_VERSION: &str = "Unknown";

/// Authenticated 1Password SDK client.
///
/// Cloning a `Client` shares the same underlying SDK session handle. The handle
/// is released in `core.wasm` when the last clone is dropped.
#[derive(Clone)]
pub struct Client {
    inner: Arc<InnerClient>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Returns a [`ClientBuilder`] for configuring and authenticating a new client.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Accesses the Secrets API (`op://` resolution).
    pub fn secrets(&self) -> SecretsClient<'_> {
        SecretsClient::new(&self.inner)
    }

    /// Accesses the Items API (CRUD, batch operations, files, and sharing).
    pub fn items(&self) -> ItemsClient<'_> {
        ItemsClient::new(&self.inner)
    }

    /// Accesses the Vaults API (vault CRUD and group permissions).
    pub fn vaults(&self) -> VaultsClient<'_> {
        VaultsClient::new(&self.inner)
    }

    /// Accesses the Environments API (Environments and Environment secrets).
    pub fn environments(&self) -> EnvironmentsClient<'_> {
        EnvironmentsClient::new(&self.inner)
    }

    /// Accesses the Groups API.
    pub fn groups(&self) -> GroupsClient<'_> {
        GroupsClient::new(&self.inner)
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.inner.id()
    }
}

/// Builder for configuring and initializing a [`Client`].
#[derive(Clone)]
pub struct ClientBuilder {
    config: ClientConfig,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("config", &self.config)
            .finish()
    }
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    /// Creates a new builder with default SDK metadata.
    pub fn new() -> Self {
        Self {
            config: ClientConfig::default_config(),
        }
    }

    /// Authenticates using a 1Password Service Account token.
    #[must_use]
    pub fn service_account_token(mut self, token: impl Into<String>) -> Self {
        self.config.service_account_token = token.into();
        self
    }

    /// Sets the integration name and version reported to 1Password.
    #[must_use]
    pub fn integration_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.config.integration_name = name.into();
        self.config.integration_version = version.into();
        self
    }

    /// Initializes the client against the shared 1Password SDK WebAssembly core.
    pub fn build(self) -> Result<Client> {
        if self.config.service_account_token.trim().is_empty() {
            return Err(Error::InvalidConfig(
                "service account token must not be empty",
            ));
        }
        let core = get_extism_core()?;
        self.build_with_core(core)
    }

    pub(crate) fn build_with_core(self, core: CoreWrapper) -> Result<Client> {
        let id = core.init_client(&self.config)?;
        Ok(Client {
            inner: Arc::new(InnerClient::new(id, core)),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::core::Core;
    use crate::types::{
        CreateEnvironmentSecretInput, DocumentCreateParams, EditEnvironmentSecretInput,
        FileAttributes, FileCreateParams, GroupAccess, GroupGetParams, GroupVaultAccess,
        ItemCategory, ItemCreateParams, ItemListFilter, ItemShareAccountPolicy, ItemShareDuration,
        ItemShareFiles, ItemShareParams, VaultCreateParams, VaultGetParams, VaultListParams,
        VaultUpdateParams,
    };

    #[derive(Default)]
    struct MockCore {
        inits: Mutex<Vec<Value>>,
        invokes: Mutex<Vec<Value>>,
        releases: Mutex<Vec<u64>>,
        next_response: Mutex<String>,
    }

    impl MockCore {
        fn with_response(response: impl Into<String>) -> Arc<Self> {
            Arc::new(Self {
                next_response: Mutex::new(response.into()),
                ..Self::default()
            })
        }

        fn set_response(&self, response: impl Into<String>) {
            *self.next_response.lock().expect("lock") = response.into();
        }

        fn last_invoke(&self) -> Value {
            self.invokes
                .lock()
                .expect("lock")
                .last()
                .cloned()
                .expect("at least one invoke")
        }
    }

    impl Core for MockCore {
        fn init_client(&self, config: &[u8]) -> Result<Vec<u8>> {
            let parsed: Value = serde_json::from_slice(config)?;
            self.inits.lock().expect("lock").push(parsed);
            Ok(b"42".to_vec())
        }

        fn invoke(&self, invoke_config: &[u8]) -> Result<Vec<u8>> {
            let parsed: Value = serde_json::from_slice(invoke_config)?;
            self.invokes.lock().expect("lock").push(parsed);
            Ok(self.next_response.lock().expect("lock").as_bytes().to_vec())
        }

        fn release_client(&self, client_id: &[u8]) {
            let id: u64 = serde_json::from_slice(client_id).expect("valid client id");
            self.releases.lock().expect("lock").push(id);
        }
    }

    fn mock_client(core: &Arc<MockCore>) -> Client {
        Client::builder()
            .service_account_token("ops_dummy")
            .integration_info("unit", "1.0.0")
            .build_with_core(CoreWrapper::new(Arc::clone(core) as Arc<dyn Core>))
            .expect("mock client builds")
    }

    fn sample_item_json() -> Value {
        json!({
            "id": "i1",
            "title": "t1",
            "category": "Password",
            "vaultId": "v1",
            "fields": [],
            "sections": [],
            "notes": "",
            "tags": [],
            "websites": [],
            "version": 1,
            "files": [],
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z"
        })
    }

    fn sample_vault_json() -> Value {
        json!({
            "id": "v1",
            "title": "Vault",
            "description": "",
            "vaultType": "userCreated",
            "activeItemCount": 0,
            "contentVersion": 1,
            "attributeVersion": 1
        })
    }

    fn sample_vault_overview_json() -> Value {
        json!({
            "id": "v1",
            "title": "Vault",
            "description": "",
            "vaultType": "userCreated",
            "activeItemCount": 0,
            "contentVersion": 1,
            "attributeVersion": 1,
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z"
        })
    }

    fn sample_env_json() -> Value {
        json!({
            "id": "e1",
            "name": "prod",
            "contentVersion": 1,
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z"
        })
    }

    fn assert_method(core: &MockCore, expected_name: &str, expected_keys: &[&str]) {
        let last = core.last_invoke();
        assert_eq!(last["invocation"]["clientId"], 42);
        assert_eq!(last["invocation"]["parameters"]["name"], expected_name);
        let obj = last["invocation"]["parameters"]["parameters"]
            .as_object()
            .expect("params object");
        assert_eq!(
            obj.len(),
            expected_keys.len(),
            "params for {expected_name}: {obj:?}"
        );
        for key in expected_keys {
            assert!(
                obj.contains_key(*key),
                "missing key {key} in {expected_name}"
            );
        }
    }

    #[test]
    fn client_clone_releases_only_on_last_drop() {
        let core = MockCore::with_response("null");
        let client_a = mock_client(&core);
        assert_eq!(client_a.id(), 42);
        let client_b = client_a.clone();
        drop(client_a);
        assert!(core.releases.lock().expect("lock").is_empty());
        drop(client_b);
        assert_eq!(*core.releases.lock().expect("lock"), vec![42]);
    }

    #[test]
    fn malformed_response_error_never_leaks_decrypted_values() {
        let mut item = sample_item_json();
        item["fields"] = json!([{
            "id": "otp",
            "title": "otp",
            "fieldType": "Totp",
            "value": "otpauth://totp/example",
            "details": {
                "type": "Otp",
                "content": "SENSITIVE_LEAK_MARKER_987"
            }
        }]);
        let core = MockCore::with_response(item.to_string());
        let client = mock_client(&core);

        let err = client
            .items()
            .get("v1", "i1")
            .expect_err("mis-shaped Otp details must fail deserialization");
        assert!(matches!(err, Error::Serialization { .. }), "got {err:?}");
        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(
            !display.contains("SENSITIVE_LEAK_MARKER_987"),
            "display leaked value: {display}"
        );
        assert!(
            !debug.contains("SENSITIVE_LEAK_MARKER_987"),
            "debug leaked value: {debug}"
        );
    }

    #[test]
    fn secrets_and_groups_wire_methods_match_upstream() {
        let core = MockCore::with_response(r#""s3cr3t""#);
        let client = mock_client(&core);

        assert_eq!(
            client.secrets().resolve("op://v/i/f").expect("resolve"),
            "s3cr3t"
        );
        assert_method(&core, "SecretsResolve", &["secret_reference"]);

        core.set_response(r#"{"individualResponses":{}}"#);
        let _ = client
            .secrets()
            .resolve_all(&["op://v/i/f"])
            .expect("resolve_all");
        assert_method(&core, "SecretsResolveAll", &["secret_references"]);

        core.set_response(
            json!({
                "id": "g1",
                "title": "Devs",
                "description": "",
                "groupType": "userDefined",
                "state": "active"
            })
            .to_string(),
        );
        let _ = client
            .groups()
            .get(
                "g1",
                &GroupGetParams {
                    vault_permissions: Some(true),
                },
            )
            .expect("groups get");
        assert_method(&core, "GroupsGet", &["group_id", "group_params"]);
    }

    #[test]
    fn vaults_wire_methods_match_upstream() {
        let core = MockCore::with_response(sample_vault_json().to_string());
        let client = mock_client(&core);

        let _ = client
            .vaults()
            .create(&VaultCreateParams {
                title: "V".to_owned(),
                description: None,
                allow_admins_access: Some(true),
            })
            .expect("create");
        assert_method(&core, "VaultsCreate", &["params"]);

        core.set_response(format!("[{}]", sample_vault_overview_json()));
        let _ = client
            .vaults()
            .list(Some(&VaultListParams {
                decrypt_details: Some(true),
            }))
            .expect("list");
        assert_method(&core, "VaultsList", &["params"]);

        core.set_response(sample_vault_overview_json().to_string());
        let _ = client.vaults().get_overview("v1").expect("overview");
        assert_method(&core, "VaultsGetOverview", &["vault_id"]);

        core.set_response(sample_vault_json().to_string());
        let _ = client
            .vaults()
            .get(
                "v1",
                &VaultGetParams {
                    accessors: Some(true),
                },
            )
            .expect("get");
        assert_method(&core, "VaultsGet", &["vault_id", "vault_params"]);

        let _ = client
            .vaults()
            .update(
                "v1",
                &VaultUpdateParams {
                    title: Some("V2".to_owned()),
                    description: None,
                },
            )
            .expect("update");
        assert_method(&core, "VaultsUpdate", &["vault_id", "params"]);

        core.set_response("null");
        client.vaults().delete("v1").expect("delete");
        assert_method(&core, "VaultsDelete", &["vault_id"]);

        client
            .vaults()
            .grant_group_permissions(
                "v1",
                &[GroupAccess {
                    group_id: "g1".to_owned(),
                    permissions: 32,
                }],
            )
            .expect("grant");
        assert_method(
            &core,
            "VaultsGrantGroupPermissions",
            &["vault_id", "group_permissions_list"],
        );

        client
            .vaults()
            .update_group_permissions(&[GroupVaultAccess {
                vault_id: "v1".to_owned(),
                group_id: "g1".to_owned(),
                permissions: 32,
            }])
            .expect("update perms");
        assert_method(
            &core,
            "VaultsUpdateGroupPermissions",
            &["group_permissions_list"],
        );

        client
            .vaults()
            .revoke_group_permissions("v1", "g1")
            .expect("revoke");
        assert_method(
            &core,
            "VaultsRevokeGroupPermissions",
            &["vault_id", "group_id"],
        );
    }

    #[test]
    fn items_wire_methods_match_upstream() {
        let core = MockCore::with_response(sample_item_json().to_string());
        let client = mock_client(&core);

        let create_params = ItemCreateParams {
            category: ItemCategory::Password,
            vault_id: "v1".to_owned(),
            title: "t1".to_owned(),
            fields: Vec::new(),
            sections: Vec::new(),
            notes: None,
            tags: Vec::new(),
            websites: Vec::new(),
            files: Vec::new(),
            document: None,
        };
        let item = client.items().create(&create_params).expect("create");
        assert_method(&core, "ItemsCreate", &["params"]);

        core.set_response(r#"{"individualResponses":[]}"#);
        let _ = client
            .items()
            .create_all("v1", &[create_params])
            .expect("create_all");
        assert_method(&core, "ItemsCreateAll", &["vault_id", "params"]);

        core.set_response(sample_item_json().to_string());
        let _ = client.items().get("v1", "i1").expect("get");
        assert_method(&core, "ItemsGet", &["vault_id", "item_id"]);

        core.set_response(r#"{"individualResponses":[]}"#);
        let _ = client.items().get_all("v1", &["i1"]).expect("get_all");
        assert_method(&core, "ItemsGetAll", &["vault_id", "item_ids"]);

        core.set_response(sample_item_json().to_string());
        let _ = client.items().put(&item).expect("put");
        assert_method(&core, "ItemsPut", &["item"]);

        core.set_response("null");
        client.items().delete("v1", "i1").expect("delete");
        assert_method(&core, "ItemsDelete", &["vault_id", "item_id"]);

        core.set_response(r#"{"individualResponses":{"i1":{"content":null}}}"#);
        let _ = client
            .items()
            .delete_all("v1", &["i1"])
            .expect("delete_all");
        assert_method(&core, "ItemsDeleteAll", &["vault_id", "item_ids"]);

        core.set_response("null");
        client.items().archive("v1", "i1").expect("archive");
        assert_method(&core, "ItemsArchive", &["vault_id", "item_id"]);

        core.set_response("[]");
        let _ = client
            .items()
            .list(
                "v1",
                &[ItemListFilter::ByState {
                    active: true,
                    archived: true,
                }],
            )
            .expect("list");
        assert_method(&core, "ItemsList", &["vault_id", "filters"]);
    }

    #[test]
    fn items_files_wire_methods_match_upstream() {
        let core = MockCore::with_response(sample_item_json().to_string());
        let client = mock_client(&core);
        let item = client.items().get("v1", "i1").expect("item");

        let _ = client
            .items()
            .files()
            .attach(
                &item,
                &FileCreateParams {
                    name: "a.bin".to_owned(),
                    content: vec![1, 2, 3],
                    section_id: "s1".to_owned(),
                    field_id: "f1".to_owned(),
                },
            )
            .expect("attach");
        assert_method(&core, "ItemsFilesAttach", &["item", "file_params"]);

        core.set_response(r#""ZHVtbXkAa2V5Cg==""#);
        let bytes = client
            .items()
            .files()
            .read(
                "v1",
                "i1",
                &FileAttributes {
                    name: "k".to_owned(),
                    id: "fid".to_owned(),
                    size: 10,
                },
            )
            .expect("read");
        assert_eq!(bytes, b"dummy\0key\n");
        assert_method(&core, "ItemsFilesRead", &["vault_id", "item_id", "attr"]);

        core.set_response(sample_item_json().to_string());
        let _ = client
            .items()
            .files()
            .delete(&item, "s1", "f1")
            .expect("files delete");
        assert_method(
            &core,
            "ItemsFilesDelete",
            &["item", "section_id", "field_id"],
        );

        let _ = client
            .items()
            .files()
            .replace_document(
                &item,
                &DocumentCreateParams {
                    name: "k".to_owned(),
                    content: vec![9],
                },
            )
            .expect("replace_document");
        assert_method(&core, "ItemsFilesReplaceDocument", &["item", "doc_params"]);
    }

    #[test]
    fn items_shares_wire_methods_match_upstream() {
        let core = MockCore::with_response(sample_item_json().to_string());
        let client = mock_client(&core);
        let item = client.items().get("v1", "i1").expect("item");

        let policy = ItemShareAccountPolicy {
            max_expiry: ItemShareDuration::ThirtyDays,
            default_expiry: ItemShareDuration::SevenDays,
            max_views: None,
            allowed_types: Vec::new(),
            allowed_recipient_types: Vec::new(),
            files: ItemShareFiles {
                allowed: false,
                max_size: 0,
                allowed_types: None,
                allowed_recipient_types: None,
                max_expiry: None,
                default_expiry: None,
                max_views: None,
            },
        };
        core.set_response(serde_json::to_string(&policy).expect("json"));
        let _ = client
            .items()
            .shares()
            .get_account_policy("v1", "i1")
            .expect("policy");
        assert_method(
            &core,
            "ItemsSharesGetAccountPolicy",
            &["vault_id", "item_id"],
        );

        core.set_response("[]");
        let _ = client
            .items()
            .shares()
            .validate_recipients(&policy, &["a@example.com"])
            .expect("validate_recipients");
        assert_method(
            &core,
            "ItemsSharesValidateRecipients",
            &["policy", "recipients"],
        );

        core.set_response(r#""https://share.1password.com/s#abc""#);
        let url = client
            .items()
            .shares()
            .create(&item, &policy, &ItemShareParams::default())
            .expect("share create");
        assert_eq!(url, "https://share.1password.com/s#abc");
        assert_method(&core, "ItemsSharesCreate", &["item", "policy", "params"]);
    }

    #[test]
    #[expect(deprecated, reason = "verifying deprecated wire method parity")]
    fn environments_wire_methods_match_upstream() {
        let core = MockCore::with_response(r#"{"variables":[]}"#);
        let client = mock_client(&core);

        let _ = client
            .environments()
            .get_variables("e1")
            .expect("get_variables");
        assert_method(&core, "EnvironmentsGetVariables", &["environment_id"]);

        core.set_response(sample_env_json().to_string());
        let _ = client.environments().create("prod").expect("create");
        assert_method(&core, "EnvironmentsCreate", &["environment_name"]);

        let _ = client.environments().get("e1").expect("get");
        assert_method(&core, "EnvironmentsGet", &["environment_name_id"]);

        core.set_response(format!("[{}]", sample_env_json()));
        let _ = client.environments().list().expect("list");
        assert_method(&core, "EnvironmentsList", &[]);

        core.set_response(sample_env_json().to_string());
        let _ = client.environments().edit("e1", "staging").expect("edit");
        assert_method(&core, "EnvironmentsEdit", &["environment_name_id", "name"]);

        core.set_response("null");
        client.environments().delete("e1").expect("delete");
        assert_method(&core, "EnvironmentsDelete", &["environment_name_id"]);

        let sec_json = r#"{"name":"KEY","value":"VAL","concealed":true}"#;
        core.set_response(sec_json);
        let _ = client
            .environments()
            .get_secret("e1", "KEY", true)
            .expect("get_secret");
        assert_method(
            &core,
            "EnvironmentsGetSecret",
            &["environment_name_id", "secret_name", "reveal"],
        );

        core.set_response(format!("[{sec_json}]"));
        let _ = client
            .environments()
            .list_secrets("e1", false)
            .expect("list_secrets");
        assert_method(
            &core,
            "EnvironmentsListSecrets",
            &["environment_name_id", "reveal"],
        );

        core.set_response(sec_json);
        let _ = client
            .environments()
            .create_secret(
                "e1",
                &CreateEnvironmentSecretInput {
                    name: "KEY".to_owned(),
                    ..Default::default()
                },
            )
            .expect("create_secret");
        assert_method(
            &core,
            "EnvironmentsCreateSecret",
            &["environment_name_id", "input"],
        );

        let _ = client
            .environments()
            .edit_secret("e1", "KEY", &EditEnvironmentSecretInput::default())
            .expect("edit_secret");
        assert_method(
            &core,
            "EnvironmentsEditSecret",
            &["environment_name_id", "secret_name", "input"],
        );

        core.set_response("null");
        client
            .environments()
            .delete_secret("e1", "KEY")
            .expect("delete_secret");
        assert_method(
            &core,
            "EnvironmentsDeleteSecret",
            &["environment_name_id", "secret_name"],
        );
    }

    #[test]
    fn nested_debug_surfaces_redact_all_sensitive_fields() {
        use crate::core::{Invocation, InvokeConfig, Parameters, params};
        use crate::types::{
            AddressFieldDetails, AutofillBehavior, ItemField, ItemFieldDetails, ItemFieldType,
            ItemUpdateFailureReason, ItemsGetAllError, OtpFieldDetails, ResolveAllResponse,
            ResolveReferenceError, ResolvedReference, Response, Website,
        };
        use std::collections::HashMap;

        const CANARY: &str = "NESTED_CANARY_77319";
        let quiet = |v: &dyn fmt::Debug| !format!("{v:?} {v:#?}").contains(CANARY);

        let otp = OtpFieldDetails {
            code: Some(CANARY.to_owned()),
            error_message: Some(CANARY.to_owned()),
        };
        assert!(quiet(&otp));

        let addr = AddressFieldDetails {
            street: CANARY.to_owned(),
            city: CANARY.to_owned(),
            country: CANARY.to_owned(),
            zip: CANARY.to_owned(),
            state: CANARY.to_owned(),
        };
        assert!(quiet(&addr));

        let field = ItemField {
            id: "f1".to_owned(),
            title: "f1".to_owned(),
            section_id: None,
            field_type: ItemFieldType::Totp,
            value: CANARY.to_owned(),
            details: Some(ItemFieldDetails::Otp(otp)),
        };
        assert!(quiet(&field));

        let website = Website {
            url: format!("https://example.invalid/?q={CANARY}"),
            label: "site".to_owned(),
            autofill_behavior: AutofillBehavior::Never,
        };
        assert!(quiet(&website));

        let mut item: crate::types::Item =
            serde_json::from_value(sample_item_json()).expect("sample item");
        item.fields.push(field);
        item.websites.push(website);
        assert!(quiet(&item));

        let invoke = InvokeConfig {
            invocation: Invocation {
                client_id: Some(1),
                parameters: Parameters {
                    name: "SecretsResolve".to_owned(),
                    parameters: params([("secret_reference", Value::String(CANARY.to_owned()))]),
                },
            },
        };
        assert!(quiet(&invoke));

        let mut responses = HashMap::new();
        responses.insert(
            format!("op://v/i/{CANARY}"),
            Response {
                content: Some(ResolvedReference {
                    secret: CANARY.to_owned(),
                    item_id: "i1".to_owned(),
                    vault_id: "v1".to_owned(),
                }),
                error: Some(ResolveReferenceError::Parsing(CANARY.to_owned())),
            },
        );
        let resolve_all = ResolveAllResponse {
            individual_responses: responses,
        };
        assert!(quiet(&resolve_all));
        assert!(quiet(&ResolveReferenceError::UnableToGenerateTotpCode(
            CANARY.to_owned()
        )));
        assert!(quiet(&ItemUpdateFailureReason::ItemValidationError(
            CANARY.to_owned()
        )));
        assert!(quiet(&ItemUpdateFailureReason::Internal(CANARY.to_owned())));
        assert!(quiet(&ItemsGetAllError::Internal(CANARY.to_owned())));
    }

    #[test]
    fn core_wrapper_enforces_message_limit_on_init_and_invoke() {
        use crate::core::{Invocation, InvokeConfig, MESSAGE_LIMIT, Parameters, params};

        let core = MockCore::with_response("1");
        let wrapper = CoreWrapper::new(Arc::clone(&core) as Arc<dyn Core>);

        let mut oversized_config = ClientConfig::default_config();
        oversized_config.integration_name = "x".repeat(MESSAGE_LIMIT);
        let err = wrapper
            .init_client(&oversized_config)
            .expect_err("oversized init must fail before transport");
        assert!(matches!(err, Error::MessageTooLarge { .. }), "{err:?}");
        assert!(core.inits.lock().expect("lock").is_empty());

        let oversized_call = InvokeConfig {
            invocation: Invocation {
                client_id: Some(1),
                parameters: Parameters {
                    name: "ItemsCreate".to_owned(),
                    parameters: params([("payload", Value::String("x".repeat(MESSAGE_LIMIT)))]),
                },
            },
        };
        let err = wrapper
            .invoke(&oversized_call)
            .expect_err("oversized invoke must fail before transport");
        assert!(matches!(err, Error::MessageTooLarge { .. }), "{err:?}");
        assert!(core.invokes.lock().expect("lock").is_empty());
    }
}
