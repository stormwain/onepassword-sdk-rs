//! Shared Extism WebAssembly runtime hosting 1Password's `core.wasm`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use extism::{DebugOptions, Manifest, Plugin, PluginBuilder, Wasm};
use wasmtime::ProfilingStrategy;

use super::Core;
use super::CoreWrapper;
use super::http::{HttpState, http_functions};
use super::imported::imported_functions;
use crate::errors::{Error, Result, RuntimeErrorKind, classify_error};

/// Embedded 1Password SDK WebAssembly core (`1Password/onepassword-sdk-go` v0.5.0),
/// copied into `OUT_DIR/core.wasm` after SHA-256 verification by `build.rs`.
const CORE_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core.wasm"));

/// Upper bound on any single SDK call inside `core.wasm` (including outbound HTTP).
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

const INIT_CLIENT_FN: &str = "init_client";
const INVOKE_FN: &str = "invoke";
const RELEASE_CLIENT_FN: &str = "release_client";

static SHARED_CORE: Mutex<Option<Arc<ExtismCore>>> = Mutex::new(None);

/// Initializes or returns the process-wide shared `ExtismCore`.
///
/// Concurrent cold starts serialize on `SHARED_CORE` so only one WebAssembly
/// module is loaded into memory. Failed initializations are not cached.
pub(crate) fn get_extism_core() -> Result<CoreWrapper> {
    get_extism_core_with(&SHARED_CORE, || {
        let (plugin, http_state) = load_wasm()?;
        Ok(Arc::new(ExtismCore {
            plugin: Mutex::new(plugin),
            http_state,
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

fn load_wasm() -> Result<(Plugin, Arc<Mutex<HttpState>>)> {
    let http_state = Arc::new(Mutex::new(HttpState::default()));
    let manifest = Manifest::new([Wasm::data(CORE_WASM)]).with_timeout(CALL_TIMEOUT);
    let mut functions = imported_functions();
    functions.extend(http_functions(Arc::clone(&http_state)));
    let plugin = PluginBuilder::new(manifest)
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
        })?;
    Ok((plugin, http_state))
}

/// Ensures `allow_file_download_redirect` is always cleared when an Extism call exits,
/// even if a host callback or plugin trap unwinds.
struct CallScopeGuard<'a> {
    http_state: &'a Mutex<HttpState>,
}

impl Drop for CallScopeGuard<'_> {
    fn drop(&mut self) {
        self.http_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_call_eligibility();
    }
}

/// Extism-backed [`Core`] implementation shared across clients.
pub(crate) struct ExtismCore {
    plugin: Mutex<Plugin>,
    http_state: Arc<Mutex<HttpState>>,
}

impl ExtismCore {
    fn call(
        &self,
        function_name: &str,
        payload: &[u8],
        allow_file_download_redirect: bool,
    ) -> Result<Vec<u8>> {
        let mut plugin = self.plugin.lock().map_err(|_| Error::Runtime {
            kind: RuntimeErrorKind::LockPoisoned,
        })?;
        self.http_state
            .lock()
            .map_err(|_| Error::Runtime {
                kind: RuntimeErrorKind::LockPoisoned,
            })?
            .begin_call(allow_file_download_redirect);
        let _guard = CallScopeGuard {
            http_state: &self.http_state,
        };
        let outcome = plugin.call::<&[u8], Vec<u8>>(function_name, payload);
        let (status, transport_err) = self
            .http_state
            .lock()
            .map_err(|_| Error::Runtime {
                kind: RuntimeErrorKind::LockPoisoned,
            })?
            .finish_call();
        outcome.map_err(|err| classify_error(&err.to_string(), status, transport_err))
    }
}

impl Core for ExtismCore {
    fn init_client(&self, config: &[u8]) -> Result<Vec<u8>> {
        self.call(INIT_CLIENT_FN, config, false)
    }

    fn invoke(&self, invoke_config: &[u8]) -> Result<Vec<u8>> {
        self.call(INVOKE_FN, invoke_config, false)
    }

    fn invoke_file_read(&self, invoke_config: &[u8]) -> Result<Vec<u8>> {
        self.call(INVOKE_FN, invoke_config, true)
    }

    fn release_client(&self, client_id: &[u8]) {
        let _ = self.call(RELEASE_CLIENT_FN, client_id, false);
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
        let (plugin, _) = load_wasm().expect("core.wasm loads cleanly");
        assert!(plugin.function_exists(INIT_CLIENT_FN));
        assert!(plugin.function_exists(INVOKE_FN));
        assert!(plugin.function_exists(RELEASE_CLIENT_FN));
    }

    #[test]
    fn file_download_eligibility_never_leaks_to_following_operation() {
        let state = Mutex::new(HttpState::default());
        {
            let mut locked = state.lock().expect("lock");
            locked.begin_call(true);
            assert!(locked.allows_file_download_redirect());
            locked.reset_http_attempt();
            assert!(
                locked.allows_file_download_redirect(),
                "per-HTTP reset must preserve current ItemsFilesRead eligibility"
            );
            let _ = locked.finish_call();
            assert!(!locked.allows_file_download_redirect());
        }
        {
            let mut locked = state.lock().expect("lock");
            locked.begin_call(true);
        }
        {
            let _guard = CallScopeGuard { http_state: &state };
        }
        assert!(
            !state.lock().expect("lock").allows_file_download_redirect(),
            "CallScopeGuard must clear eligibility on exit"
        );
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
