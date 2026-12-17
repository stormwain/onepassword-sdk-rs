<p align="center">
  <h1 align="center">Unofficial Rust port of the 1Password Go SDK</h1>
</p>

<p align="center">
  <h4 align="center">Build Rust integrations that programmatically interact with 1Password.</h4>
</p>

<p align="center">
  <a href="https://developer.1password.com/docs/sdks/">1Password SDK Documentation</a> | <a href="./examples">Examples</a>
</p>

---

*Unofficial port of the 1Password Go SDK; not affiliated with 1Password. Tracks [`1Password/onepassword-sdk-go`](https://github.com/1Password/onepassword-sdk-go) (`v0.5.0`) and runs the official SDK WebAssembly core (`core.wasm`) via Extism. `core.wasm` is not redistributed in this repository; `build.rs` downloads it directly from `1Password/onepassword-sdk-go` at the commit and SHA-256 pinned in [`UPSTREAM.toml`](./UPSTREAM.toml) (or reads `ONEPASSWORD_CORE_WASM_PATH` for offline builds). Outbound HTTP uses HTTPS to `*.1password.{com,ca,eu}` on port 443 for API calls, ignores environment proxy variables, keeps all non-download calls and writes strictly same-origin, permits `ItemsFilesRead` alone on an initial bodyless `GET` to follow at most one headerless redirect to the matching regional `*.1passwordusercontent.{com,ca,eu}` content domain on port 443, and enforces a 60-second timeout per call. Licensed under [MIT](./LICENSE). Use of the 1Password APIs and services accessed through these tools is governed by the [1Password API Terms of Service](https://1password.com/legal/api-sdk-terms-of-service).*

## Get started

### 1Password Service Account

[Service account authentication](https://developer.1password.com/docs/sdks/concepts/#1password-service-account) is best for automated access and limiting your integration to least privilege access. To set up the SDK to authenticate with a service account token:

1. [Create a service account](https://my.1password.com/developer-tools/infrastructure-secrets/serviceaccount/?source=github-sdk) and give it the appropriate permissions in the vaults where the items you want to use with the SDK are saved.
2. Provision your service account token. We recommend provisioning your token from the environment. For example, to export your token to the `OP_SERVICE_ACCOUNT_TOKEN` environment variable:

   **macOS or Linux**

   ```bash
   export OP_SERVICE_ACCOUNT_TOKEN=<your-service-account-token>
   ```

   **Windows**

   ```powershell
   $Env:OP_SERVICE_ACCOUNT_TOKEN = "<your-service-account-token>"
   ```

3. Add the crate to your `Cargo.toml` pinned to a commit:

   ```toml
   [dependencies]
   onepassword-sdk = { git = "https://github.com/stormwain/onepassword-sdk-rs.git", rev = "<commit-sha>" }
   ```

4. Use the Rust SDK in your project:

```rust
use onepassword_sdk::Client;

fn main() -> onepassword_sdk::Result<()> {
    let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN")
        .expect("OP_SERVICE_ACCOUNT_TOKEN must be set");

    let client = Client::builder()
        .service_account_token(token)
        // Set the following to your own integration name and version.
        .integration_info("My 1Password Integration", "v1.0.0")
        .build()?;

    let secret = client.secrets().resolve("op://vault/item/field")?;
    // do something with the secret
    let _ = secret;
    Ok(())
}
```

Make sure to use [secret reference URIs](https://developer.1password.com/docs/cli/secret-reference-syntax/) with the syntax `op://vault/item/field` to securely load secrets from 1Password into your code.

## Supported functionality

This port tracks [`1Password/onepassword-sdk-go`](https://github.com/1Password/onepassword-sdk-go) (`UPSTREAM.toml`).

### Item management

**Operations:**

- [x] [Retrieve secrets](https://developer.1password.com/docs/sdks/load-secrets)
- [x] [Retrieve items](https://developer.1password.com/docs/sdks/manage-items#get-an-item)
- [x] [Create items](https://developer.1password.com/docs/sdks/manage-items#create-an-item)
- [x] [Update items](https://developer.1password.com/docs/sdks/manage-items#update-an-item)
- [x] [Delete items](https://developer.1password.com/docs/sdks/manage-items#delete-an-item)
- [x] [Archive items](https://developer.1password.com/docs/sdks/manage-items/#archive-an-item)
- [x] [List items](https://developer.1password.com/docs/sdks/list-vaults-items/)
- [x] [Share items](https://developer.1password.com/docs/sdks/share-items)
- [x] [Generate PIN, random and memorable passwords](https://developer.1password.com/docs/sdks/manage-items#generate-a-password)

**Field types:**

- [x] API Keys
- [x] Passwords
- [x] Concealed fields
- [x] Text fields
- [x] Notes
- [x] SSH private keys, public keys, fingerprint and key type
- [x] One-time passwords
- [x] URLs
- [x] Websites (used to suggest and autofill logins)
- [x] Phone numbers
- [x] Credit card types
- [x] Credit card numbers
- [x] Emails
- [x] References to other items
- [x] Address
- [x] Date
- [x] MM/YY
- [x] File attachments and Document items
- [x] Menu
- [ ] Passkeys

### Vault management

- [x] [Retrieve vaults](https://developer.1password.com/docs/sdks/vaults#get-a-vault-overview)
- [x] [Create vaults](https://developer.1password.com/docs/sdks/vaults#create-a-vault)
- [x] [Update vaults](https://developer.1password.com/docs/sdks/vaults#update-a-vault)
- [x] [Delete vaults](https://developer.1password.com/docs/sdks/vaults#delete-a-vault)
- [x] [List vaults](https://developer.1password.com/docs/sdks/list-vaults-items#list-vaults)
- [x] [Manage group vault permissions](https://developer.1password.com/docs/sdks/vault-permissions)
- [ ] Manage user vault permissions

### User & access management

- [ ] Provision users
- [ ] Retrieve users
- [ ] List users
- [ ] Suspend users
- [x] [Retrieve groups](https://developer.1password.com/docs/sdks/groups/)
- [ ] List groups
- [ ] Create groups
- [ ] Update group membership

### Environments management

- [x] [Manage 1Password Environments](https://developer.1password.com/docs/sdks/environments)

### Compliance & reporting

- [ ] Watchtower insights
- [ ] Travel mode
- [ ] Events. For now, use the [1Password Events Reporting API](https://developer.1password.com/docs/events-api/) directly.

### Authentication

- [x] [1Password Service Accounts](https://developer.1password.com/docs/sdks/concepts#1password-service-account)
- [ ] [User authentication (desktop app)](https://developer.1password.com/docs/sdks/concepts#1password-desktop-app)
- [ ] 1Password Connect

## Learn more

- [Load secrets](https://developer.1password.com/docs/sdks/load-secrets)
- [Manage 1Password Environments](https://developer.1password.com/docs/sdks/environments)
- [Manage items](https://developer.1password.com/docs/sdks/manage-items)
- [Manage files](https://developer.1password.com/docs/sdks/files)
- [Share items](https://developer.1password.com/docs/sdks/share-items)
- [List vaults and items](https://developer.1password.com/docs/sdks/list-vaults-items)
- [Manage vaults](https://developer.1password.com/docs/sdks/vaults)
- [Manage vault permissions](https://developer.1password.com/docs/sdks/vault-permissions)
- [Manage groups](https://developer.1password.com/docs/sdks/groups)
- [1Password SDK concepts](https://developer.1password.com/docs/sdks/concepts)
