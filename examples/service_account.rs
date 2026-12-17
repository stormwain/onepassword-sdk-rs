//! Demonstrates basic Service Account operations with the 1Password Rust SDK.
//!
//! Set `OP_SERVICE_ACCOUNT_TOKEN` and `OP_SECRET_REF` (e.g. `op://vault/item/field`)
//! before running:
//!
//! ```bash
//! cargo run --example service_account
//! ```

use std::error::Error;

use onepassword_sdk::{Client, PasswordRecipe, Secrets};

fn main() -> Result<(), Box<dyn Error>> {
    let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN")?;
    let client = Client::builder()
        .service_account_token(token)
        .integration_info("My 1Password Integration", "v1.0.0")
        .build()?;

    let vaults = client.vaults().list(None)?;
    println!("Accessible vaults: {}", vaults.len());
    for vault in &vaults {
        println!("  {} ({})", vault.title, vault.id);
    }

    if let Ok(reference) = std::env::var("OP_SECRET_REF") {
        Secrets::validate_secret_reference(&reference)?;
        let value = client.secrets().resolve(&reference)?;
        println!("Resolved secret length: {} bytes", value.len());
    }

    let generated = Secrets::generate_password(&PasswordRecipe::Random {
        include_digits: true,
        include_symbols: true,
        length: 32,
    })?;
    println!(
        "Generated sample password length: {}",
        generated.password.len()
    );

    Ok(())
}
