//! Tests exercising the embedded official `core.wasm` offline (no network, no credentials).

use onepassword_sdk::{
    Client, DocumentCreateParams, Error, FileCreateParams, Group, Item, ItemCategory,
    ItemCreateParams, ItemField, ItemFieldDetails, ItemFieldType, ItemListFilter,
    ItemShareAccountPolicy, ItemUpdateFailureReason, ItemsGetAllError, PasswordRecipe,
    ResolveReferenceError, Secrets, SeparatorType, ValidRecipient, Vault, WordListType,
};

#[test]
fn validate_secret_reference_accepts_valid_uris() {
    Secrets::validate_secret_reference("op://vault/item/field")
        .expect("standard reference should be valid");
    Secrets::validate_secret_reference("op://vault/item/section/field")
        .expect("section reference should be valid");
    Secrets::validate_secret_reference("op://vault/item/field?attribute=otp")
        .expect("query attribute reference should be valid");
}

#[test]
fn validate_secret_reference_rejects_invalid_uris() {
    let err = Secrets::validate_secret_reference("not-a-reference")
        .expect_err("missing op:// prefix must fail");
    assert!(matches!(err, Error::Core { .. }));
    assert!(!err.to_string().contains("not-a-reference"), "{err}");

    let err = Secrets::validate_secret_reference("op://vault-only")
        .expect_err("incomplete URI must fail");
    assert!(matches!(err, Error::Core { .. }));
    assert!(!err.to_string().contains("vault-only"), "{err}");
}

#[test]
fn generate_password_random_exercises_csprng_and_clock_host_functions() {
    let resp = Secrets::generate_password(&PasswordRecipe::Random {
        include_digits: true,
        include_symbols: false,
        length: 32,
    })
    .expect("random password generation should succeed");

    assert_eq!(resp.password.len(), 32);
    assert!(resp.password.chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(resp.password.chars().any(|c| c.is_ascii_digit()));
}

#[test]
fn generate_password_pin_and_memorable_work() {
    let pin = Secrets::generate_password(&PasswordRecipe::Pin { length: 8 })
        .expect("pin generation should succeed");
    assert_eq!(pin.password.len(), 8);
    assert!(pin.password.chars().all(|c| c.is_ascii_digit()));

    let memorable = Secrets::generate_password(&PasswordRecipe::Memorable {
        separator_type: SeparatorType::Hyphens,
        capitalize: true,
        word_list_type: WordListType::FullWords,
        word_count: 4,
    })
    .expect("memorable password generation should succeed");
    assert_eq!(memorable.password.split('-').count(), 4);
}

#[test]
fn client_builder_rejects_empty_and_malformed_tokens() {
    let err = Client::builder()
        .service_account_token("   ")
        .build()
        .expect_err("blank token must be rejected locally");
    assert!(matches!(err, Error::InvalidConfig(_)));

    let err = Client::builder()
        .service_account_token("invalid-not-a-real-token")
        .integration_info("test", "0.1.0")
        .build()
        .expect_err("malformed token must be rejected by core.wasm");
    assert!(
        matches!(err, Error::Core { .. } | Error::Runtime { .. }),
        "unexpected error variant: {err:?}"
    );
    assert!(
        !format!("{err} {err:?}").contains("invalid-not-a-real-token"),
        "error echoed input token: {err:?}"
    );
}

#[test]
fn secret_types_redact_values_in_debug() {
    for kind in [
        ItemFieldType::Text,
        ItemFieldType::Url,
        ItemFieldType::Email,
        ItemFieldType::Concealed,
        ItemFieldType::Totp,
        ItemFieldType::SshKey,
        ItemFieldType::CreditCardNumber,
        ItemFieldType::Unsupported,
    ] {
        let field = ItemField {
            id: "secret_field".to_owned(),
            title: "secret_field".to_owned(),
            section_id: None,
            field_type: kind,
            value: "TOP_SECRET_VALUE".to_owned(),
            details: None,
        };
        let dbg = format!("{field:?}");
        assert!(
            !dbg.contains("TOP_SECRET_VALUE"),
            "debug leaked {kind:?} secret: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
    }

    let create = ItemCreateParams {
        category: ItemCategory::SecureNote,
        vault_id: "v1".to_owned(),
        title: "note".to_owned(),
        fields: Vec::new(),
        sections: Vec::new(),
        notes: Some("PRIVATE_RECOVERY_NOTE".to_owned()),
        tags: Vec::new(),
        websites: Vec::new(),
        files: Vec::new(),
        document: None,
    };
    let create_dbg = format!("{create:?}");
    assert!(
        !create_dbg.contains("PRIVATE_RECOVERY_NOTE"),
        "{create_dbg}"
    );

    let item: Item = serde_json::from_value(serde_json::json!({
        "id": "i1",
        "title": "note",
        "category": "SecureNote",
        "vaultId": "v1",
        "fields": [],
        "sections": [],
        "notes": "PRIVATE_RECOVERY_NOTE",
        "tags": [],
        "websites": [],
        "version": 1,
        "files": [],
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z"
    }))
    .expect("deserialize item");
    let item_dbg = format!("{item:?}");
    assert!(!item_dbg.contains("PRIVATE_RECOVERY_NOTE"), "{item_dbg}");

    let builder = Client::builder().service_account_token("ops_super_secret_token");
    let dbg = format!("{builder:?}");
    assert!(
        !dbg.contains("ops_super_secret_token"),
        "builder leaked token: {dbg}"
    );
}

#[test]
fn deserializes_explicit_null_optional_lists_from_core() {
    let vault: Vault = serde_json::from_value(serde_json::json!({
        "id": "v1",
        "title": "Vault",
        "description": "",
        "vaultType": "userCreated",
        "activeItemCount": 0,
        "contentVersion": 1,
        "attributeVersion": 1,
        "access": null
    }))
    .expect("vault with access: null");
    assert_eq!(vault.access, None);

    let group: Group = serde_json::from_value(serde_json::json!({
        "id": "g1",
        "title": "Team",
        "description": "",
        "groupType": "userDefined",
        "state": "active",
        "vaultAccess": null
    }))
    .expect("group with vaultAccess: null");
    assert_eq!(group.vault_access, None);

    let policy: ItemShareAccountPolicy = serde_json::from_value(serde_json::json!({
        "maxExpiry": "ThirtyDays",
        "defaultExpiry": "SevenDays",
        "maxViews": null,
        "allowedTypes": ["Authenticated"],
        "allowedRecipientTypes": ["Email"],
        "files": {
            "allowed": false,
            "maxSize": 0,
            "allowedTypes": null,
            "allowedRecipientTypes": null,
            "maxExpiry": null,
            "defaultExpiry": null,
            "maxViews": null
        }
    }))
    .expect("share policy with null file lists");
    assert_eq!(policy.files.allowed_types, None);
    assert_eq!(policy.files.allowed_recipient_types, None);
}

#[test]
fn wire_json_matches_upstream_go_sdk_contract() {
    let filter = ItemListFilter::ByState {
        active: true,
        archived: true,
    };
    assert_eq!(
        serde_json::to_value(filter).expect("serialize filter"),
        serde_json::json!({
            "type": "ByState",
            "content": { "active": true, "archived": true }
        })
    );

    let doc = ItemCreateParams {
        category: ItemCategory::Document,
        vault_id: "v1".to_owned(),
        title: "key".to_owned(),
        fields: Vec::new(),
        sections: Vec::new(),
        notes: None,
        tags: Vec::new(),
        websites: Vec::new(),
        files: Vec::new(),
        document: Some(DocumentCreateParams {
            name: "sample.key".to_owned(),
            content: b"sample\0key\n".to_vec(),
        }),
    };
    let doc_json = serde_json::to_value(&doc).expect("serialize doc");
    assert_eq!(doc_json["category"], "Document");
    assert_eq!(doc_json["vaultId"], "v1");
    assert_eq!(doc_json["document"]["name"], "sample.key");
    // Standard base64 of b"sample\0key\n"
    assert_eq!(doc_json["document"]["content"], "c2FtcGxlAGtleQo=");

    let file = FileCreateParams {
        name: "f.bin".to_owned(),
        content: vec![0, 1, 255],
        section_id: "s1".to_owned(),
        field_id: "f1".to_owned(),
    };
    let file_json = serde_json::to_value(&file).expect("serialize file");
    assert_eq!(file_json["content"], "AAH/");

    let recipient = ValidRecipient::Email {
        email: "a@example.com".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&recipient).expect("serialize recipient"),
        serde_json::json!({
            "type": "Email",
            "parameters": { "email": "a@example.com" }
        })
    );

    let err_wire = r#"{"type":"sSHKeyMetadataNotFound"}"#;
    let parsed: ResolveReferenceError =
        serde_json::from_str(err_wire).expect("parse quirky ssh key error");
    assert_eq!(parsed, ResolveReferenceError::SshKeyMetadataNotFound);

    let update_err: ItemUpdateFailureReason =
        serde_json::from_str(r#"{"type":"itemValidationError","message":"bad field"}"#)
            .expect("parse update error");
    assert_eq!(
        update_err,
        ItemUpdateFailureReason::ItemValidationError("bad field".to_owned())
    );

    let get_err: ItemsGetAllError =
        serde_json::from_str(r#"{"type":"itemNotFound"}"#).expect("parse get all error");
    assert_eq!(get_err, ItemsGetAllError::ItemNotFound);

    let details: ItemFieldDetails =
        serde_json::from_str(r#"{"type":"Otp","content":{"code":"123456","errorMessage":null}}"#)
            .expect("parse otp details");
    assert!(matches!(details, ItemFieldDetails::Otp(d) if d.code.as_deref() == Some("123456")));
}

#[test]
fn extism_dumps_and_wasmtime_cache_stay_disabled_under_env_overrides() {
    if std::env::var_os("ONEPASSWORD_SDK_HARDENING_CHILD").is_some() {
        Secrets::validate_secret_reference("op://vault/item/field")
            .expect("child core.wasm must load and accept valid reference");
        let err = Secrets::validate_secret_reference("x")
            .expect_err("invalid reference must return Core error");
        assert!(
            matches!(err, Error::Core { .. }),
            "expected Core error from loaded core.wasm, got {err:?}"
        );
        let err = Client::builder()
            .service_account_token("ops_e30")
            .integration_info("child-probe", "0.5.0")
            .build()
            .expect_err("malformed token must fail in core.wasm");
        assert!(
            matches!(err, Error::Core { .. }),
            "expected Core error on malformed token, got {err:?}"
        );
        return;
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "onepassword-sdk-rs-hardening-{}-{nanos}",
        std::process::id()
    ));
    let home = root.join("home");
    let cache_home = home.join(".cache");
    std::fs::create_dir_all(&cache_home).expect("create temp home");

    let memdump = root.join("mem.bin");
    let coredump = root.join("core.dump");
    let cache_cfg = root.join("wasmtime-cache.toml");
    // Valid wasmtime 50 cache config so the child proves `with_cache_disabled()` overrides it.
    std::fs::write(&cache_cfg, "[cache]\n").expect("write cache cfg");

    let exe = std::env::current_exe().expect("test binary path");
    let status = std::process::Command::new(exe)
        .arg("--exact")
        .arg("extism_dumps_and_wasmtime_cache_stay_disabled_under_env_overrides")
        .env("ONEPASSWORD_SDK_HARDENING_CHILD", "1")
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("EXTISM_MEMDUMP", &memdump)
        .env("EXTISM_COREDUMP", &coredump)
        .env("EXTISM_DEBUG", "1")
        .env("EXTISM_CACHE_CONFIG", &cache_cfg)
        .status()
        .expect("spawn child test");
    assert!(status.success(), "child test exited with {status}");

    assert!(
        !memdump.exists(),
        "EXTISM_MEMDUMP must not write plugin memory to disk"
    );
    assert!(
        !coredump.exists(),
        "EXTISM_COREDUMP must not write plugin coredump to disk"
    );
    assert!(
        !cache_home.join("wasmtime").exists(),
        "wasmtime native-code cache must stay disabled"
    );

    let _ = std::fs::remove_dir_all(&root);
}
