//! Demonstrates listing secrets from a 1Password Environment.
//!
//! Set `OP_SERVICE_ACCOUNT_TOKEN` and `OP_ENVIRONMENT_ID` before running:
//!
//! ```bash
//! cargo run --example environments
//! ```

use std::error::Error;

use onepassword_sdk::Client;

fn main() -> Result<(), Box<dyn Error>> {
    let environment_id = std::env::var("OP_ENVIRONMENT_ID")?;
    let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN")?;

    let client = Client::builder()
        .service_account_token(token)
        .integration_info("Environments Example", "1.0.0")
        .build()?;

    let secrets = client.environments().list_secrets(&environment_id, false)?;
    println!("Environment has {} secret(s):", secrets.len());
    for secret in &secrets {
        println!("  {} (concealed: {})", secret.name, secret.concealed);
    }

    Ok(())
}
