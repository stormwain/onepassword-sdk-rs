//! Live integration tests against a dedicated disposable 1Password test vault.
//!
//! All tests in this file are `#[ignore]` by default and never run in CI without
//! explicit credentials:
//!
//! ```bash
//! OP_SERVICE_ACCOUNT_TOKEN=<disposable-writer-token> \
//! OP_TEST_VAULT=<disposable-vault-name> \
//! cargo test --test live_integration -- --ignored --nocapture
//! ```

use onepassword_sdk::{
    Client, DocumentCreateParams, ItemCategory, ItemCreateParams, ItemField, ItemFieldType,
    ItemListFilter, ItemState, VaultGetParams,
};

#[test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN and OP_TEST_VAULT for a disposable test vault"]
fn live_roundtrip_items_documents_archive_and_vault_access() {
    let token =
        std::env::var("OP_SERVICE_ACCOUNT_TOKEN").expect("OP_SERVICE_ACCOUNT_TOKEN must be set");
    let vault_name =
        std::env::var("OP_TEST_VAULT").expect("OP_TEST_VAULT must be set to a disposable vault");

    let client = Client::builder()
        .service_account_token(token)
        .integration_info("onepassword-sdk-rs-live-test", "0.5.0")
        .build()
        .expect("client init");

    let vaults = client.vaults().list(None).expect("vaults list");
    let vault = vaults
        .iter()
        .find(|v| v.title == vault_name)
        .expect("disposable test vault must be accessible");

    let detailed = client
        .vaults()
        .get(
            &vault.id,
            &VaultGetParams {
                accessors: Some(true),
            },
        )
        .expect("vaults get");
    assert_eq!(detailed.id, vault.id);

    verify_password_item(&client, &vault.id, &vault_name);
    verify_document_and_archive(&client, &vault.id);
}

fn verify_password_item(client: &Client, vault_id: &str, vault_name: &str) {
    let created = client
        .items()
        .create(&ItemCreateParams {
            category: ItemCategory::Password,
            vault_id: vault_id.to_owned(),
            title: "sdk-rs-live-password".to_owned(),
            fields: vec![
                ItemField {
                    id: "password".to_owned(),
                    title: "password".to_owned(),
                    section_id: None,
                    field_type: ItemFieldType::Concealed,
                    value: "dummy-generated-secret".to_owned(),
                    details: None,
                },
                ItemField {
                    id: "custom_field".to_owned(),
                    title: "custom_field".to_owned(),
                    section_id: None,
                    field_type: ItemFieldType::Concealed,
                    value: "sample-value".to_owned(),
                    details: None,
                },
            ],
            sections: Vec::new(),
            notes: Some("created by onepassword-sdk-rs live test".to_owned()),
            tags: Vec::new(),
            websites: Vec::new(),
            files: Vec::new(),
            document: None,
        })
        .expect("create password item");

    let resolved = client
        .secrets()
        .resolve(&format!("op://{vault_name}/sdk-rs-live-password/password"))
        .expect("resolve password");
    assert!(
        resolved == "dummy-generated-secret",
        "resolved password did not match expected value"
    );

    let resolved_custom = client
        .secrets()
        .resolve(&format!(
            "op://{vault_name}/sdk-rs-live-password/custom_field"
        ))
        .expect("resolve custom field");
    assert!(
        resolved_custom == "sample-value",
        "resolved custom field did not match expected value"
    );

    client
        .items()
        .delete(vault_id, &created.id)
        .expect("delete password item");
}

fn verify_document_and_archive(client: &Client, vault_id: &str) {
    let binary_payload = b"dummy\0binary\nkey\xff".to_vec();
    let doc_item = client
        .items()
        .create(&ItemCreateParams {
            category: ItemCategory::Document,
            vault_id: vault_id.to_owned(),
            title: "sdk-rs-live-doc".to_owned(),
            fields: Vec::new(),
            sections: Vec::new(),
            notes: None,
            tags: Vec::new(),
            websites: Vec::new(),
            files: Vec::new(),
            document: Some(DocumentCreateParams {
                name: "sample.key".to_owned(),
                content: binary_payload.clone(),
            }),
        })
        .expect("create document item");

    let doc_attr = doc_item
        .document
        .as_ref()
        .expect("document item must have FileAttributes");
    let downloaded = client
        .items()
        .files()
        .read(vault_id, &doc_item.id, doc_attr)
        .expect("download document");
    assert!(
        downloaded == binary_payload,
        "downloaded document bytes did not match uploaded payload"
    );

    client
        .items()
        .archive(vault_id, &doc_item.id)
        .expect("archive document");
    let listed = client
        .items()
        .list(
            vault_id,
            &[ItemListFilter::ByState {
                active: true,
                archived: true,
            }],
        )
        .expect("list active + archived");
    let archived_entry = listed
        .iter()
        .find(|entry| entry.id == doc_item.id)
        .expect("archived document should appear with archived=true");
    assert_eq!(archived_entry.state, ItemState::Archived);

    client
        .items()
        .delete(vault_id, &doc_item.id)
        .expect("delete archived document item");
}
