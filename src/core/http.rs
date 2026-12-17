//! Hardened outbound HTTP host functions for `core.wasm`.
//!
//! Shadows Extism's built-in `extism:host/env::{http_request, http_status_code, http_headers}`
//! functions with a transport that:
//! - enforces HTTPS on approved production 1Password origins (`*.1password.{com,ca,eu}:443`) only;
//! - disables automatic redirects in `ureq` and refuses any redirect that changes origin
//!   (scheme, host, or port), bounding same-origin redirects to 5 hops;
//! - ignores environment proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`);
//! - bounds both total call duration and maximum response body size;
//! - records last HTTP status and transport failure kind in [`HttpState`] so the core wrapper
//!   can classify HTTP 429 rate limits and transport failures without exposing wire text.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use extism::{
    CurrentPlugin, EXTISM_ENV_MODULE, Error as ExtismError, Function, UserData, Val, ValType,
};
use serde::Deserialize;
use url::{Host, Url};

use super::MESSAGE_LIMIT;

/// Approved production 1Password parent domains.
const ALLOWED_PRODUCTION_DOMAINS: [&str; 3] = ["1password.com", "1password.ca", "1password.eu"];

/// Maximum number of same-origin redirects permitted for a single HTTP request.
const MAX_REDIRECTS: usize = 5;

/// Default timeout when the plugin manifest has no remaining deadline.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Classified host-side HTTP transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportFailure {
    /// Request or redirect was blocked by URL, origin, or redirect-count policy.
    Policy,
    /// Request or response read exceeded the call deadline.
    Timeout,
    /// DNS, TCP, TLS, or HTTP wire transport failed.
    Network,
    /// Response body exceeded the configured maximum byte limit.
    ResponseLimit,
}

/// Shared transport status recorded per host HTTP call.
#[derive(Debug, Default)]
pub(crate) struct HttpState {
    pub(crate) last_status: u16,
    pub(crate) transport_error: Option<TransportFailure>,
}

impl HttpState {
    pub(crate) fn reset(&mut self) {
        self.last_status = 0;
        self.transport_error = None;
    }
}

#[derive(Deserialize)]
struct HostHttpRequest {
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    method: Option<String>,
}

/// Returns the hardened `extism:host/env` HTTP host functions wired to `shared_state`.
pub(crate) fn http_functions(shared_state: Arc<Mutex<HttpState>>) -> Vec<Function> {
    let state = UserData::new(shared_state);
    vec![
        Function::new(
            "http_request",
            [ValType::I64, ValType::I64],
            [ValType::I64],
            state.clone(),
            http_request_callback,
        )
        .with_namespace(EXTISM_ENV_MODULE),
        Function::new(
            "http_status_code",
            [],
            [ValType::I32],
            state,
            http_status_code_callback,
        )
        .with_namespace(EXTISM_ENV_MODULE),
        Function::new(
            "http_headers",
            [],
            [ValType::I64],
            UserData::new(()),
            http_headers_callback,
        )
        .with_namespace(EXTISM_ENV_MODULE),
    ]
}

fn with_http_state<T>(
    user_data: &UserData<Arc<Mutex<HttpState>>>,
    f: impl FnOnce(&mut HttpState) -> T,
) -> Result<T, ExtismError> {
    let outer = user_data
        .get()
        .map_err(|_| ExtismError::msg("http state unavailable"))?;
    let shared = outer
        .lock()
        .map_err(|_| ExtismError::msg("http state outer lock poisoned"))?
        .clone();
    let mut state = shared
        .lock()
        .map_err(|_| ExtismError::msg("http state lock poisoned"))?;
    Ok(f(&mut state))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Extism host function callback signature requires UserData by value"
)]
fn http_status_code_callback(
    _plugin: &mut CurrentPlugin,
    _inputs: &[Val],
    outputs: &mut [Val],
    user_data: UserData<Arc<Mutex<HttpState>>>,
) -> Result<(), ExtismError> {
    let status = with_http_state(&user_data, |state| state.last_status)?;
    let out = outputs
        .first_mut()
        .ok_or_else(|| ExtismError::msg("http_status_code missing output slot"))?;
    *out = Val::I32(i32::from(status));
    Ok(())
}

fn http_headers_callback(
    _plugin: &mut CurrentPlugin,
    _inputs: &[Val],
    outputs: &mut [Val],
    _user_data: UserData<()>,
) -> Result<(), ExtismError> {
    let out = outputs
        .first_mut()
        .ok_or_else(|| ExtismError::msg("http_headers missing output slot"))?;
    *out = Val::I64(0);
    Ok(())
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Extism host function callback signature requires UserData by value"
)]
fn http_request_callback(
    plugin: &mut CurrentPlugin,
    inputs: &[Val],
    outputs: &mut [Val],
    user_data: UserData<Arc<Mutex<HttpState>>>,
) -> Result<(), ExtismError> {
    with_http_state(&user_data, HttpState::reset)?;

    let req_offset = inputs
        .first()
        .and_then(Val::i64)
        .ok_or_else(|| ExtismError::msg("http_request missing request offset"))?;
    let body_offset = inputs
        .get(1)
        .and_then(Val::i64)
        .ok_or_else(|| ExtismError::msg("http_request missing body offset"))?;
    let out = outputs
        .first_mut()
        .ok_or_else(|| ExtismError::msg("http_request missing output slot"))?;

    let req_u64 = u64::try_from(req_offset)
        .map_err(|_| ExtismError::msg("http_request negative request offset"))?;
    let req_handle = plugin
        .memory_handle(req_u64)
        .ok_or_else(|| ExtismError::msg("http_request invalid request handle"))?;
    let req_result = serde_json::from_slice::<HostHttpRequest>(plugin.memory_bytes(req_handle)?);
    let _ = plugin.memory_free(req_handle);

    let body: Option<Vec<u8>> = match body_offset.cmp(&0) {
        std::cmp::Ordering::Greater => {
            let body_u64 = body_offset.cast_unsigned();
            let body_handle = plugin
                .memory_handle(body_u64)
                .ok_or_else(|| ExtismError::msg("http_request invalid body handle"))?;
            let borrowed = plugin.memory_bytes(body_handle)?;
            if borrowed.len() > MESSAGE_LIMIT {
                let _ = plugin.memory_free(body_handle);
                let _ = with_http_state(&user_data, |state| {
                    state.transport_error = Some(TransportFailure::Policy);
                });
                return Err(ExtismError::msg("http_request body exceeds message limit"));
            }
            let bytes = borrowed.to_vec();
            let _ = plugin.memory_free(body_handle);
            Some(bytes)
        }
        std::cmp::Ordering::Less => {
            return Err(ExtismError::msg("http_request negative body offset"));
        }
        std::cmp::Ordering::Equal => None,
    };

    let req = req_result.map_err(|_| ExtismError::msg("http_request malformed request JSON"))?;
    let timeout = plugin.time_remaining().unwrap_or(DEFAULT_REQUEST_TIMEOUT);
    let policy = TransportPolicy::production(timeout, MESSAGE_LIMIT);

    let response = match execute_http(
        &policy,
        &req.url,
        req.method.as_deref().unwrap_or("GET"),
        &req.headers,
        body.as_deref(),
    ) {
        Ok(resp) => resp,
        Err((failure, msg)) => {
            let _ = with_http_state(&user_data, |state| {
                state.transport_error = Some(failure);
            });
            return Err(ExtismError::msg(msg));
        }
    };

    with_http_state(&user_data, |state| {
        state.last_status = response.status;
    })?;

    let mem = plugin.memory_new(&response.body)?;
    *out = Val::I64(mem.offset().cast_signed());
    Ok(())
}

struct TransportPolicy {
    https_only: bool,
    timeout: Duration,
    max_response_bytes: usize,
    max_redirects: usize,
    #[cfg(test)]
    allow_loopback_ports: Vec<u16>,
}

impl TransportPolicy {
    const fn production(timeout: Duration, max_response_bytes: usize) -> Self {
        Self {
            https_only: true,
            timeout,
            max_response_bytes,
            max_redirects: MAX_REDIRECTS,
            #[cfg(test)]
            allow_loopback_ports: Vec::new(),
        }
    }

    const fn ureq_https_only(&self) -> bool {
        #[cfg(test)]
        {
            self.https_only && self.allow_loopback_ports.is_empty()
        }
        #[cfg(not(test))]
        {
            self.https_only
        }
    }

    fn validate_url(&self, url: &Url) -> Result<(), (TransportFailure, &'static str)> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err((TransportFailure::Policy, "HTTP URL userinfo is not allowed"));
        }

        #[cfg(test)]
        if let Some(port) = url.port()
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && self.allow_loopback_ports.contains(&port)
        {
            return Ok(());
        }

        if self.https_only && url.scheme() != "https" {
            return Err((TransportFailure::Policy, "HTTP request must use HTTPS"));
        }
        if !matches!(url.port(), None | Some(443)) {
            return Err((
                TransportFailure::Policy,
                "HTTP request uses disallowed port",
            ));
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return Err((
                TransportFailure::Policy,
                "HTTP request requires a domain host",
            ));
        };
        if !is_approved_production_host(domain) {
            return Err((TransportFailure::Policy, "HTTP request host is not allowed"));
        }
        Ok(())
    }
}

/// Validates that `host` is a strict subdomain of an approved production 1Password domain.
pub(crate) fn is_approved_production_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return false;
    }
    let lowered = host.to_ascii_lowercase();
    let Some(prefix) = ALLOWED_PRODUCTION_DOMAINS
        .iter()
        .find_map(|parent| lowered.strip_suffix(&format!(".{parent}")))
    else {
        return false;
    };
    if prefix.is_empty() {
        return false;
    }
    prefix.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn send_single_hop(
    policy: &TransportPolicy,
    url: &Url,
    method: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    remaining: Duration,
) -> Result<ureq::http::Response<ureq::Body>, (TransportFailure, &'static str)> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .https_only(policy.ureq_https_only())
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .timeout_global(Some(remaining))
            .build(),
    );

    let mut builder = ureq::http::Request::builder()
        .method(method)
        .uri(url.as_str());
    for (k, v) in headers {
        builder = builder.header(k.as_str(), v.as_str());
    }

    let result = if let Some(bytes) = body {
        let req = builder
            .body(bytes)
            .map_err(|_| (TransportFailure::Policy, "HTTP request build failed"))?;
        agent.run(req)
    } else {
        let req = builder
            .body(())
            .map_err(|_| (TransportFailure::Policy, "HTTP request build failed"))?;
        agent.run(req)
    };
    result.map_err(|err| match err {
        ureq::Error::Timeout(_) => (TransportFailure::Timeout, "HTTP request timed out"),
        _ => (TransportFailure::Network, "HTTP transport error"),
    })
}

fn execute_http(
    policy: &TransportPolicy,
    initial_url: &str,
    initial_method: &str,
    initial_headers: &BTreeMap<String, String>,
    initial_body: Option<&[u8]>,
) -> Result<HttpResponse, (TransportFailure, &'static str)> {
    let mut current_url = Url::parse(initial_url)
        .map_err(|_| (TransportFailure::Policy, "HTTP request URL is invalid"))?;
    policy.validate_url(&current_url)?;

    let mut method = initial_method.to_ascii_uppercase();
    let mut headers = initial_headers.clone();
    let mut body: Option<Vec<u8>> = initial_body.map(<[u8]>::to_vec);
    let deadline = Instant::now() + policy.timeout;

    for hop in 0..=policy.max_redirects {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((TransportFailure::Timeout, "HTTP request timed out"));
        };
        if remaining.is_zero() {
            return Err((TransportFailure::Timeout, "HTTP request timed out"));
        }

        let response = send_single_hop(
            policy,
            &current_url,
            &method,
            &headers,
            body.as_deref(),
            remaining,
        )?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(location_hdr) = response.headers().get("location")
        {
            if hop == policy.max_redirects {
                return Err((TransportFailure::Policy, "HTTP redirect limit exceeded"));
            }
            let location = location_hdr
                .to_str()
                .map_err(|_| (TransportFailure::Policy, "HTTP redirect location invalid"))?;
            let next_url = current_url
                .join(location)
                .map_err(|_| (TransportFailure::Policy, "HTTP redirect URL invalid"))?;
            policy.validate_url(&next_url)?;
            if next_url.origin() != current_url.origin() {
                return Err((
                    TransportFailure::Policy,
                    "HTTP redirect to different origin blocked",
                ));
            }
            if status == 303 || (matches!(status, 301 | 302) && method == "POST") {
                "GET".clone_into(&mut method);
                body = None;
                headers.retain(|k, _| {
                    !k.eq_ignore_ascii_case("content-length")
                        && !k.eq_ignore_ascii_case("content-type")
                });
            }
            current_url = next_url;
            continue;
        }

        let max = policy.max_response_bytes;
        let mut resp_bytes = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(max as u64 + 1)
            .read_to_end(&mut resp_bytes)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::TimedOut || Instant::now() >= deadline {
                    (TransportFailure::Timeout, "HTTP request timed out")
                } else {
                    (TransportFailure::Network, "HTTP response read failed")
                }
            })?;
        if resp_bytes.len() > max {
            return Err((
                TransportFailure::ResponseLimit,
                "HTTP response exceeds maximum byte limit",
            ));
        }

        return Ok(HttpResponse {
            status,
            body: resp_bytes,
        });
    }

    Err((TransportFailure::Policy, "HTTP redirect limit exceeded"))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    #[test]
    fn production_policy_allows_only_approved_https_origins() {
        let policy = TransportPolicy::production(Duration::from_secs(5), 1024);

        for good in [
            "https://my.1password.com/api/v1/auth",
            "https://b5.1password.ca/api/v1/items",
            "https://sub.b5.1password.eu:443/v2",
            "https://MY.1PASSWORD.COM/case",
        ] {
            let url = Url::parse(good).expect("parse good url");
            assert!(policy.validate_url(&url).is_ok(), "should allow {good}");
        }

        for bad in [
            "http://my.1password.com/api",
            "https://1password.com/api",
            "https://my.1password.com:8443/api",
            "https://user:pass@my.1password.com/api",
            "https://my.1password.com.evil.example/api",
            "https://evil1password.com/api",
            "https://my.b5staging.com/api",
            "https://my.b5dev.com/api",
            "https://my.b5test.ca/api",
            "https://my.b5local.com/api",
            "https://127.0.0.1/api",
            "https://my.1password.com./api",
            "https://-bad.1password.com/api",
            "https://bad..1password.com/api",
        ] {
            let url = Url::parse(bad).expect("parse bad url");
            assert!(policy.validate_url(&url).is_err(), "should reject {bad}");
        }
    }

    fn spawn_scripted_server(
        responses: Vec<String>,
        delay: Duration,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let handle = thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0_u8; 2048];
                let _ = stream.read(&mut req_buf);
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (port, hits, handle)
    }

    #[test]
    fn blocks_redirect_to_disallowed_host_without_following() {
        let (target_port, target_hits, _target_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil".to_owned()],
            Duration::ZERO,
        );
        let (origin_port, origin_hits, origin_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/steal\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );

        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_loopback_ports: vec![origin_port],
        };
        let (kind, msg) = execute_http(
            &policy,
            &format!("http://127.0.0.1:{origin_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("redirect to disallowed port must be blocked");
        assert_eq!(kind, TransportFailure::Policy);
        assert!(msg.contains("HTTPS"), "{msg}");

        origin_thread.join().expect("origin server exited");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn blocks_cross_origin_redirect_even_between_allowed_origins() {
        for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let (second_port, second_hits, _second_thread) = spawn_scripted_server(
                vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()],
                Duration::ZERO,
            );
            let (first_port, first_hits, first_thread) = spawn_scripted_server(
                vec![format!(
                    "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:{second_port}/write\r\nContent-Length: 0\r\n\r\n"
                )],
                Duration::ZERO,
            );

            let policy = TransportPolicy {
                https_only: true,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
                max_redirects: 5,
                allow_loopback_ports: vec![first_port, second_port],
            };
            let mut headers = BTreeMap::new();
            headers.insert(
                "X-AgileBits-Session-ID".to_owned(),
                "sess-marker".to_owned(),
            );
            let (kind, msg) = execute_http(
                &policy,
                &format!("http://127.0.0.1:{first_port}/write"),
                "POST",
                &headers,
                Some(b"write-body"),
            )
            .err()
            .expect("cross-origin redirect must be blocked even when destination is allowed");
            assert_eq!(kind, TransportFailure::Policy);
            assert!(msg.contains("different origin"), "{msg}");

            first_thread.join().expect("first server joined");
            assert_eq!(first_hits.load(Ordering::SeqCst), 1);
            assert_eq!(second_hits.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn blocks_redirect_to_external_https_host_and_downgrades() {
        for location in [
            "https://evil.example/steal",
            "http://my.1password.com/downgrade",
            "https://my.b5staging.com/staging",
        ] {
            let (origin_port, _, origin_thread) = spawn_scripted_server(
                vec![format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                )],
                Duration::ZERO,
            );
            let policy = TransportPolicy {
                https_only: true,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
                max_redirects: 5,
                allow_loopback_ports: vec![origin_port],
            };
            let result = execute_http(
                &policy,
                &format!("http://127.0.0.1:{origin_port}/start"),
                "GET",
                &BTreeMap::new(),
                None,
            );
            assert!(
                matches!(result, Err((TransportFailure::Policy, _))),
                "redirect to {location} must fail with Policy"
            );
            origin_thread.join().expect("origin joined");
        }
    }

    #[test]
    fn enforces_redirect_hop_limit_timeout_and_response_size_cap() {
        let (loop_port, loop_hits, loop_thread) = spawn_scripted_server(
            vec![
                "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_owned(),
                "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_owned(),
                "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_owned(),
            ],
            Duration::ZERO,
        );
        let loop_policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 2,
            allow_loopback_ports: vec![loop_port],
        };
        let (kind, msg) = execute_http(
            &loop_policy,
            &format!("http://127.0.0.1:{loop_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("redirect loop must stop");
        assert_eq!(kind, TransportFailure::Policy);
        assert!(msg.contains("redirect limit"), "{msg}");
        loop_thread.join().expect("loop joined");
        assert_eq!(loop_hits.load(Ordering::SeqCst), 3);

        let (big_port, _, big_thread) = spawn_scripted_server(
            vec![
                "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n01234567890123456789012345678901"
                    .to_owned(),
            ],
            Duration::ZERO,
        );
        let cap_policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 16,
            max_redirects: 2,
            allow_loopback_ports: vec![big_port],
        };
        let (kind, msg) = execute_http(
            &cap_policy,
            &format!("http://127.0.0.1:{big_port}/big"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("oversized response must fail");
        assert_eq!(kind, TransportFailure::ResponseLimit);
        assert!(msg.contains("maximum byte limit"), "{msg}");
        big_thread.join().expect("big joined");

        let (slow_port, _, slow_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()],
            Duration::from_millis(600),
        );
        let timeout_policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_millis(120),
            max_response_bytes: 1024,
            max_redirects: 2,
            allow_loopback_ports: vec![slow_port],
        };
        let (kind, msg) = execute_http(
            &timeout_policy,
            &format!("http://127.0.0.1:{slow_port}/slow"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("slow response must time out");
        assert_eq!(kind, TransportFailure::Timeout);
        assert!(msg.contains("timed out"), "{msg}");
        slow_thread.join().expect("slow joined");
    }
}
