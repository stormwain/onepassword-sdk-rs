//! Build integrations that programmatically interact with 1Password.
//!
//! This crate is a Rust port of [`1Password/onepassword-sdk-go`](https://github.com/1Password/onepassword-sdk-go)
//! (`v0.5.0`) backed by the official SDK WebAssembly core (`core.wasm`) hosted via Extism.
//!
//! # Example
//!
//! ```no_run
//! use onepassword_sdk::Client;
//!
//! fn main() -> onepassword_sdk::Result<()> {
//!     let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN")
//!         .expect("OP_SERVICE_ACCOUNT_TOKEN must be set");
//!
//!     let client = Client::builder()
//!         .service_account_token(token)
//!         .integration_info("My 1Password Integration", "v1.0.0")
//!         .build()?;
//!
//!     let secret = client.secrets().resolve("op://vault/item/field")?;
//!     let _ = secret;
//!     Ok(())
//! }
//! ```

mod client;
mod core;
pub mod environments;
pub mod errors;
pub mod groups;
pub mod items;
pub mod items_files;
pub mod items_shares;
pub mod secrets;
pub mod types;
pub mod vaults;

pub use client::{Client, ClientBuilder, DEFAULT_INTEGRATION_NAME, DEFAULT_INTEGRATION_VERSION};
pub use errors::{
    CoreErrorKind, DestinationClass, Error, Result, RuntimeErrorKind, TransportPhase,
    TransportReason,
};
pub use secrets::Secrets;
pub use types::*;
