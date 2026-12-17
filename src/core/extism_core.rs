//! Shared Extism WebAssembly runtime hosting 1Password's `core.wasm`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use extism::{DebugOptions, Manifest, Plugin, PluginBuilder, Wasm};
use wasmtime::ProfilingStrategy;

use super::http::http_functions;
use super::imported::imported_functions;
use super::{Core, CoreWrapper, MESSAGE_LIMIT};
use crate::errors::{Error, Result, RuntimeErrorKind, unmarshal_error};

/// Embedded 1Password SDK WebAssembly core (`1Password/onepassword-sdk-go` v0.5.0),
/// copied into `OUT_DIR/core.wasm` after SHA-256 verification by `build.rs`.
const CORE_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core.wasm"));

/// Upper bound on any single SDK call inside `core.wasm` (including outbound HTTP).
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

const INIT_CLIENT_FN: &str = "init_client";
const INVOKE_FN: &str = "invoke";
const RELEASE_CLIENT_FN: &str = "release_client";

static SHARED_CORE: Mutex<Option<Arc<ExtismCore>>> = Mutex::new(None);

/// Returns approved production 1Password hosts permitted for outbound HTTPS calls.
///
/// The custom HTTP transport in `core::http` enforces strict HTTPS and production
/// domain validation on every request and every redirect hop; this manifest allowlist
/// mirrors the same production-only domains as defense in depth.
pub(crate) fn allowed_1p_hosts() -> Vec<String> {
    ["*.1password.com", "*.1password.ca", "*.1password.eu"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Initializes or returns the process-wide shared `ExtismCore`.
///
/// Concurrent cold starts serialize on `SHARED_CORE` so only one WebAssembly
/// module is loaded into memory. Failed initializations are not cached.
pub(crate) fn get_extism_core() -> Result<CoreWrapper> {
    get_extism_core_with(&SHARED_CORE, || {
        let plugin = load_wasm()?;
        Ok(Arc::new(ExtismCore {
            plugin: Mutex::new(plugin),
        }))
    })
}

fn get_extism_core_with<C, F>(slot: &Mutex<Option<Arc<C>>>, init: F) -> Result<CoreWrapper>
where
    C: Core + 'static,
    F: FnOnce() -> Result<Arc<C>>,
{
    let mut guard = slot.lock().map_err(|_| Error::Runtime {
        kind: RuntimeErrorKind::LockPoisoned,
    })?;
    if let Some(existing) = guard.as_ref() {
        return Ok(CoreWrapper::new(Arc::clone(existing) as Arc<dyn Core>));
    }
    let created = init()?;
    *guard = Some(Arc::clone(&created));
    Ok(CoreWrapper::new(created as Arc<dyn Core>))
}

fn load_wasm() -> Result<Plugin> {
    let manifest = Manifest::new([Wasm::data(CORE_WASM)])
        .with_allowed_hosts(allowed_1p_hosts().into_iter())
        .with_timeout(CALL_TIMEOUT);
    let mut functions = imported_functions();
    functions.extend(http_functions());
    PluginBuilder::new(manifest)
        .with_wasi(false)
        .with_functions(functions)
        .with_debug_options(DebugOptions {
            profiling_strategy: ProfilingStrategy::None,
            coredump: None,
            memdump: None,
            debug_info: false,
        })
        .with_cache_disabled()
        .build()
        .map_err(|_| Error::Runtime {
            kind: RuntimeErrorKind::PluginInit,
        })
}

/// Extism-backed [`Core`] implementation shared across clients.
pub(crate) struct ExtismCore {
    plugin: Mutex<Plugin>,
}

impl ExtismCore {
    fn call(&self, function_name: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let mut plugin = self.plugin.lock().map_err(|_| Error::Runtime {
            kind: RuntimeErrorKind::LockPoisoned,
        })?;
        plugin
            .call::<&[u8], Vec<u8>>(function_name, payload)
            .map_err(|err| unmarshal_error(&err.to_string()))
    }
}

impl Core for ExtismCore {
    fn init_client(&self, config: &[u8]) -> Result<Vec<u8>> {
        if config.len() > MESSAGE_LIMIT {
            return Err(Error::MessageTooLarge {
                size: config.len(),
                limit: MESSAGE_LIMIT,
            });
        }
        self.call(INIT_CLIENT_FN, config)
    }

    fn invoke(&self, invoke_config: &[u8]) -> Result<Vec<u8>> {
        if invoke_config.len() > MESSAGE_LIMIT {
            return Err(Error::MessageTooLarge {
                size: invoke_config.len(),
                limit: MESSAGE_LIMIT,
            });
        }
        self.call(INVOKE_FN, invoke_config)
    }

    fn release_client(&self, client_id: &[u8]) {
        let _ = self.call(RELEASE_CLIENT_FN, client_id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    struct DummyCore;

    impl Core for DummyCore {
        fn init_client(&self, _config: &[u8]) -> Result<Vec<u8>> {
            Ok(b"0".to_vec())
        }

        fn invoke(&self, _invoke_config: &[u8]) -> Result<Vec<u8>> {
            Ok(b"null".to_vec())
        }

        fn release_client(&self, _client_id: &[u8]) {}
    }

    #[test]
    fn loads_wasm_with_expected_exports() {
        let plugin = load_wasm().expect("core.wasm loads cleanly");
        assert!(plugin.function_exists(INIT_CLIENT_FN));
        assert!(plugin.function_exists(INVOKE_FN));
        assert!(plugin.function_exists(RELEASE_CLIENT_FN));
    }

    #[test]
    fn concurrent_cold_start_initializes_once() {
        let slot: Arc<Mutex<Option<Arc<DummyCore>>>> = Arc::new(Mutex::new(None));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for _ in 0..4 {
            let slot_clone = Arc::clone(&slot);
            let calls_clone = Arc::clone(&calls);
            handles.push(thread::spawn(move || {
                get_extism_core_with(&slot_clone, || {
                    calls_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(DummyCore))
                })
                .expect("shared core initialized")
            }));
        }

        for handle in handles {
            let _ = handle.join().expect("thread finished");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn retries_after_initialization_error() {
        let slot: Mutex<Option<Arc<DummyCore>>> = Mutex::new(None);
        let calls = AtomicUsize::new(0);

        let first = get_extism_core_with(&slot, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::Runtime {
                kind: RuntimeErrorKind::PluginInit,
            })
        });
        assert!(first.is_err());

        let second = get_extism_core_with(&slot, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(DummyCore))
        });
        assert!(second.is_ok());

        let third = get_extism_core_with(&slot, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(DummyCore))
        });
        assert!(third.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
