//! Internal bridge between the public Rust SDK API and `core.wasm`.

pub(crate) mod extism_core;
pub(crate) mod http;
mod imported;

use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::errors::{Error, Result, RuntimeErrorKind};

/// Maximum serialized FFI message size permitted by the WebAssembly boundary (50 MiB).
pub(crate) const MESSAGE_LIMIT: usize = 50 * 1024 * 1024;

/// SDK programming language identifier sent to `core.wasm`.
pub(crate) const SDK_LANGUAGE: &str = "Rust";

/// Upstream-aligned build version string emitted from `UPSTREAM.toml` by `build.rs`.
pub(crate) const SDK_SEMVER_VERSION: &str = env!("ONEPASSWORD_SDK_VERSION_BUILD");

/// Request library identifier reported to `core.wasm`.
pub(crate) const DEFAULT_REQUEST_LIBRARY: &str = "ureq";

/// Request library version emitted from `Cargo.toml` by `build.rs`.
pub(crate) const DEFAULT_REQUEST_LIBRARY_VERSION: &str = env!("ONEPASSWORD_UREQ_VERSION");

/// Low-level transport abstraction over the 1Password SDK core.
pub(crate) trait Core: Send + Sync {
    fn init_client(&self, config: &[u8]) -> Result<Vec<u8>>;
    fn invoke(&self, invoke_config: &[u8]) -> Result<Vec<u8>>;
    fn invoke_file_read(&self, invoke_config: &[u8]) -> Result<Vec<u8>> {
        self.invoke(invoke_config)
    }
    fn release_client(&self, client_id: &[u8]);
}

/// Typed wrapper around a [`Core`] implementation.
#[derive(Clone)]
pub(crate) struct CoreWrapper {
    inner: Arc<dyn Core>,
}

impl CoreWrapper {
    pub(crate) fn new(inner: Arc<dyn Core>) -> Self {
        Self { inner }
    }

    pub(crate) fn init_client(&self, config: &ClientConfig) -> Result<u64> {
        let encoded = serde_json::to_vec(config)?;
        if encoded.len() > MESSAGE_LIMIT {
            return Err(Error::MessageTooLarge {
                size: encoded.len(),
                limit: MESSAGE_LIMIT,
            });
        }
        let res = self.inner.init_client(&encoded)?;
        Ok(serde_json::from_slice(&res)?)
    }

    pub(crate) fn invoke(&self, invoke_config: &InvokeConfig) -> Result<String> {
        self.call_invoke(invoke_config, false)
    }

    pub(crate) fn invoke_file_read(&self, invoke_config: &InvokeConfig) -> Result<String> {
        self.call_invoke(invoke_config, true)
    }

    fn call_invoke(
        &self,
        invoke_config: &InvokeConfig,
        allow_file_download_redirect: bool,
    ) -> Result<String> {
        let encoded = serde_json::to_vec(invoke_config)?;
        if encoded.len() > MESSAGE_LIMIT {
            return Err(Error::MessageTooLarge {
                size: encoded.len(),
                limit: MESSAGE_LIMIT,
            });
        }
        let res = if allow_file_download_redirect {
            self.inner.invoke_file_read(&encoded)?
        } else {
            self.inner.invoke(&encoded)?
        };
        String::from_utf8(res).map_err(|_| Error::Runtime {
            kind: RuntimeErrorKind::InvalidResponse,
        })
    }

    pub(crate) fn release_client(&self, client_id: u64) {
        if let Ok(encoded) = serde_json::to_vec(&client_id) {
            self.inner.release_client(&encoded);
        }
    }
}

/// Wire configuration sent to `init_client`.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClientConfig {
    pub(crate) service_account_token: String,
    pub(crate) programming_language: String,
    pub(crate) sdk_version: String,
    pub(crate) integration_name: String,
    pub(crate) integration_version: String,
    pub(crate) request_library_name: String,
    pub(crate) request_library_version: String,
    pub(crate) os: String,
    pub(crate) os_version: String,
    pub(crate) architecture: String,
    #[serde(rename = "account_name")]
    pub(crate) account_name: Option<String>,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("service_account_token", &"[REDACTED]")
            .field("programming_language", &self.programming_language)
            .field("sdk_version", &self.sdk_version)
            .field("integration_name", &self.integration_name)
            .field("integration_version", &self.integration_version)
            .field("request_library_name", &self.request_library_name)
            .field("request_library_version", &self.request_library_version)
            .field("os", &self.os)
            .field("os_version", &self.os_version)
            .field("architecture", &self.architecture)
            .field("account_name", &self.account_name)
            .finish()
    }
}

impl ClientConfig {
    pub(crate) fn default_config() -> Self {
        Self {
            service_account_token: String::new(),
            programming_language: SDK_LANGUAGE.to_owned(),
            sdk_version: SDK_SEMVER_VERSION.to_owned(),
            integration_name: crate::DEFAULT_INTEGRATION_NAME.to_owned(),
            integration_version: crate::DEFAULT_INTEGRATION_VERSION.to_owned(),
            request_library_name: DEFAULT_REQUEST_LIBRARY.to_owned(),
            request_library_version: DEFAULT_REQUEST_LIBRARY_VERSION.to_owned(),
            os: normalized_os().to_owned(),
            os_version: "0.0.0".to_owned(),
            architecture: normalized_arch().to_owned(),
            account_name: None,
        }
    }
}

fn normalized_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

fn normalized_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Envelope passed to `core.wasm`'s `invoke` function.
#[derive(Debug, Serialize)]
pub(crate) struct InvokeConfig {
    pub(crate) invocation: Invocation,
}

/// Method invocation targeting either an initialized client or a stateless helper.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Invocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_id: Option<u64>,
    pub(crate) parameters: Parameters,
}

/// Method name and JSON parameter map for an invocation.
#[derive(Serialize)]
pub(crate) struct Parameters {
    pub(crate) name: String,
    pub(crate) parameters: Map<String, Value>,
}

impl fmt::Debug for Parameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parameters")
            .field("name", &self.name)
            .field("param_count", &self.parameters.len())
            .finish()
    }
}

/// Shared handle to an initialized client inside `core.wasm`.
///
/// Releases the client handle deterministically when the last reference drops.
pub(crate) struct InnerClient {
    id: u64,
    core: CoreWrapper,
}

impl InnerClient {
    pub(crate) fn new(id: u64, core: CoreWrapper) -> Self {
        Self { id, core }
    }

    pub(crate) fn invoke(&self, method_name: &str, params: Map<String, Value>) -> Result<String> {
        self.core.invoke(&InvokeConfig {
            invocation: Invocation {
                client_id: Some(self.id),
                parameters: Parameters {
                    name: method_name.to_owned(),
                    parameters: params,
                },
            },
        })
    }

    pub(crate) fn invoke_file_read(&self, params: Map<String, Value>) -> Result<String> {
        self.core.invoke_file_read(&InvokeConfig {
            invocation: Invocation {
                client_id: Some(self.id),
                parameters: Parameters {
                    name: "ItemsFilesRead".to_owned(),
                    parameters: params,
                },
            },
        })
    }

    pub(crate) fn invoke_json<T: serde::de::DeserializeOwned>(
        &self,
        method_name: &str,
        params: Map<String, Value>,
    ) -> Result<T> {
        let raw = self.invoke(method_name, params)?;
        Ok(serde_json::from_str(&raw)?)
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for InnerClient {
    fn drop(&mut self) {
        self.core.release_client(self.id);
    }
}

/// Helper to build a JSON parameter map from key/value pairs.
pub(crate) fn params<const N: usize>(entries: [(&str, Value); N]) -> Map<String, Value> {
    let mut map = Map::with_capacity(N);
    for (key, value) in entries {
        map.insert(key.to_owned(), value);
    }
    map
}
