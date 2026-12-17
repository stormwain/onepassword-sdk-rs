//! Hardened outbound HTTP host functions for `core.wasm`.
//!
//! Shadows Extism's built-in `extism:host/env::{http_request, http_status_code, http_headers}`
//! functions with a transport that:
//! - enforces HTTPS on approved production 1Password API origins (`*.1password.{com,ca,eu}:443`)
//!   for all initial requests;
//! - disables automatic redirects in `ureq`, keeping every non-`GET`/`HEAD` request and every
//!   request with a body strictly same-origin;
//! - permits at most one cross-origin redirect on a bodyless `GET`/`HEAD` request to documented
//!   1Password file-download domains (`*.1passwordusercontent.{com,ca,eu}:443` or
//!   `*.1password.{com,ca,eu}:443`), clearing all request headers before following the hop;
//! - ignores environment proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`);
//! - bounds both total call duration and maximum response body size;
//! - records last HTTP status and transport failure kind in [`HttpState`] so the core wrapper
//!   can classify HTTP 429/5xx, disallowed origins (scheme/host/port only), and transport
//!   failures without exposing wire text or URL paths/queries.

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
use crate::errors::RefusedOrigin;

/// Approved production 1Password API parent domains.
const ALLOWED_API_DOMAINS: [&str; 3] = ["1password.com", "1password.ca", "1password.eu"];

/// Approved 1Password user-content domains for documented saved-file download redirects
/// (`https://support.1password.com/ports-domains/`).
const ALLOWED_CONTENT_DOMAINS: [&str; 3] = [
    "1passwordusercontent.com",
    "1passwordusercontent.ca",
    "1passwordusercontent.eu",
];

/// Maximum number of total redirects permitted for a single HTTP request.
const MAX_REDIRECTS: usize = 5;

/// Maximum number of cross-origin download redirects permitted on a bodyless GET/HEAD request.
const MAX_CROSS_ORIGIN_DOWNLOAD_HOPS: usize = 1;

/// Default timeout when the plugin manifest has no remaining deadline.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Classified host-side HTTP transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransportFailure {
    /// Request or redirect targeted a disallowed origin (scheme, host, port only).
    DisallowedOrigin(RefusedOrigin),
    /// Request or redirect was blocked by non-origin policy (malformed URL, userinfo, hop limit).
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

fn refused_origin(url: &Url) -> RefusedOrigin {
    RefusedOrigin {
        scheme: url.scheme().to_owned(),
        host: url.host_str().unwrap_or("<none>").to_owned(),
        port: url.port_or_known_default(),
    }
}

struct TransportPolicy {
    https_only: bool,
    timeout: Duration,
    max_response_bytes: usize,
    max_redirects: usize,
    #[cfg(test)]
    allow_loopback_ports: Vec<u16>,
    #[cfg(test)]
    allow_download_loopback_ports: Vec<u16>,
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
            #[cfg(test)]
            allow_download_loopback_ports: Vec::new(),
        }
    }

    const fn ureq_https_only(&self) -> bool {
        #[cfg(test)]
        {
            self.https_only
                && self.allow_loopback_ports.is_empty()
                && self.allow_download_loopback_ports.is_empty()
        }
        #[cfg(not(test))]
        {
            self.https_only
        }
    }

    fn validate_initial_url(&self, url: &Url) -> Result<(), (TransportFailure, &'static str)> {
        self.validate_url_with(url, false)
    }

    fn validate_download_redirect_url(
        &self,
        url: &Url,
    ) -> Result<(), (TransportFailure, &'static str)> {
        self.validate_url_with(url, true)
    }

    fn validate_url_with(
        &self,
        url: &Url,
        allow_content_domains: bool,
    ) -> Result<(), (TransportFailure, &'static str)> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err((TransportFailure::Policy, "HTTP URL userinfo is not allowed"));
        }

        #[cfg(test)]
        if let Some(port) = url.port()
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && (self.allow_loopback_ports.contains(&port)
                || (allow_content_domains && self.allow_download_loopback_ports.contains(&port)))
        {
            return Ok(());
        }

        if self.https_only && url.scheme() != "https" {
            return Err((
                TransportFailure::DisallowedOrigin(refused_origin(url)),
                "HTTP request must use HTTPS",
            ));
        }
        if !matches!(url.port(), None | Some(443)) {
            return Err((
                TransportFailure::DisallowedOrigin(refused_origin(url)),
                "HTTP request uses disallowed port",
            ));
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return Err((
                TransportFailure::DisallowedOrigin(refused_origin(url)),
                "HTTP request requires a domain host",
            ));
        };
        let allowed = if allow_content_domains {
            is_approved_download_host(domain)
        } else {
            is_approved_api_host(domain)
        };
        if !allowed {
            return Err((
                TransportFailure::DisallowedOrigin(refused_origin(url)),
                "HTTP request host is not allowed",
            ));
        }
        Ok(())
    }
}

/// Validates that `host` is a strict subdomain of an approved production 1Password API domain.
pub(crate) fn is_approved_api_host(host: &str) -> bool {
    is_subdomain_of_any(host, &ALLOWED_API_DOMAINS)
}

/// Validates that `host` is a strict subdomain of an approved 1Password API or user-content domain.
pub(crate) fn is_approved_download_host(host: &str) -> bool {
    is_subdomain_of_any(host, &ALLOWED_API_DOMAINS)
        || is_subdomain_of_any(host, &ALLOWED_CONTENT_DOMAINS)
}

fn is_subdomain_of_any(host: &str, parents: &[&str]) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return false;
    }
    let lowered = host.to_ascii_lowercase();
    let Some(prefix) = parents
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
    policy.validate_initial_url(&current_url)?;

    let mut method = initial_method.to_ascii_uppercase();
    let mut headers = initial_headers.clone();
    let mut body: Option<Vec<u8>> = initial_body.map(<[u8]>::to_vec);
    let mut cross_origin_hops: usize = 0;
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

            if next_url.origin() == current_url.origin() {
                if !next_url.username().is_empty() || next_url.password().is_some() {
                    return Err((TransportFailure::Policy, "HTTP URL userinfo is not allowed"));
                }
                if status == 303 || (matches!(status, 301 | 302) && method == "POST") {
                    "GET".clone_into(&mut method);
                    body = None;
                    headers.retain(|k, _| {
                        !k.eq_ignore_ascii_case("content-length")
                            && !k.eq_ignore_ascii_case("content-type")
                    });
                }
            } else {
                let bodyless_read = matches!(method.as_str(), "GET" | "HEAD") && body.is_none();
                if !bodyless_read {
                    return Err((
                        TransportFailure::DisallowedOrigin(refused_origin(&next_url)),
                        "HTTP cross-origin redirect blocked for non-GET or request with body",
                    ));
                }
                if cross_origin_hops >= MAX_CROSS_ORIGIN_DOWNLOAD_HOPS {
                    return Err((
                        TransportFailure::Policy,
                        "HTTP cross-origin redirect limit exceeded",
                    ));
                }
                policy.validate_download_redirect_url(&next_url)?;
                headers.clear();
                cross_origin_hops += 1;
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
    fn production_policy_separates_initial_api_and_download_redirect_origins() {
        let policy = TransportPolicy::production(Duration::from_secs(5), 1024);

        for good_api in [
            "https://my.1password.com/api/v1/auth",
            "https://b5.1password.ca/api/v1/items",
            "https://sub.b5.1password.eu:443/v2",
            "https://MY.1PASSWORD.COM/case",
        ] {
            let url = Url::parse(good_api).expect("parse good api url");
            assert!(
                policy.validate_initial_url(&url).is_ok(),
                "should allow initial {good_api}"
            );
            assert!(
                policy.validate_download_redirect_url(&url).is_ok(),
                "should allow download redirect {good_api}"
            );
        }

        for content_only in [
            "https://files.1passwordusercontent.com/download",
            "https://c.1passwordusercontent.ca/download",
            "https://d.1passwordusercontent.eu:443/download",
        ] {
            let url = Url::parse(content_only).expect("parse content url");
            assert!(
                policy.validate_initial_url(&url).is_err(),
                "must reject content host as initial request: {content_only}"
            );
            assert!(
                policy.validate_download_redirect_url(&url).is_ok(),
                "should allow content host on download redirect: {content_only}"
            );
        }

        for bad in [
            "http://my.1password.com/api",
            "http://files.1passwordusercontent.com/file",
            "https://1password.com/api",
            "https://1passwordusercontent.com/file",
            "https://my.1password.com:8443/api",
            "https://files.1passwordusercontent.com:8443/file",
            "https://user:pass@my.1password.com/api",
            "https://my.1password.com.evil.example/api",
            "https://files.1passwordusercontent.com.evil.example/file",
            "https://bucket.s3.amazonaws.com/file",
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
            assert!(
                policy.validate_initial_url(&url).is_err(),
                "should reject initial {bad}"
            );
            assert!(
                policy.validate_download_redirect_url(&url).is_err(),
                "should reject download {bad}"
            );
        }
    }

    fn spawn_scripted_server(
        responses: Vec<String>,
        delay: Duration,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let handle = thread::spawn(move || {
            let mut captured = Vec::new();
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0_u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                captured.push(String::from_utf8_lossy(&req_buf[..n]).into_owned());
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
            captured
        });
        (port, hits, handle)
    }

    #[test]
    fn bodyless_get_redirect_to_download_origin_clears_all_headers_and_caps_at_one_hop() {
        let (download_port, download_hits, download_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ndoc\0file\n".to_owned()],
            Duration::ZERO,
        );
        let (api_port, api_hits, api_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{download_port}/dl?sig=presigned\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );

        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_loopback_ports: vec![api_port],
            allow_download_loopback_ports: vec![download_port],
        };
        let headers = BTreeMap::from([
            ("Authorization".to_owned(), "Bearer SECRET_AUTH".to_owned()),
            ("Cookie".to_owned(), "sid=SECRET_COOKIE".to_owned()),
            (
                "X-AgileBits-Session-ID".to_owned(),
                "SECRET_SESSION".to_owned(),
            ),
            ("X-AgileBits-MAC".to_owned(), "SECRET_MAC".to_owned()),
            (
                "op-throttling-token".to_owned(),
                "SECRET_THROTTLE".to_owned(),
            ),
            ("X-Custom-Secret".to_owned(), "SECRET_CUSTOM".to_owned()),
        ]);

        let resp = execute_http(
            &policy,
            &format!("http://127.0.0.1:{api_port}/api/v1/files/1"),
            "GET",
            &headers,
            None,
        )
        .expect("bodyless GET redirect to allowed download origin must succeed");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"doc\0file\n");

        let _ = api_thread.join().expect("api joined");
        let download_reqs = download_thread.join().expect("download joined");
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);
        assert_eq!(download_hits.load(Ordering::SeqCst), 1);
        assert_eq!(download_reqs.len(), 1);
        let raw_req = download_reqs[0].to_ascii_lowercase();
        for forbidden in [
            "authorization",
            "cookie",
            "x-agilebits",
            "op-throttling-token",
            "x-custom-secret",
            "secret_auth",
            "secret_cookie",
            "secret_session",
            "secret_mac",
            "secret_throttle",
            "secret_custom",
        ] {
            assert!(
                !raw_req.contains(forbidden),
                "download hop leaked {forbidden}: {raw_req}"
            );
        }

        // Done checking header clearing on a single hop.
    }

    #[test]
    fn cross_origin_download_redirect_is_capped_at_one_hop() {
        // A second cross-origin hop must be refused even if the third origin is allowed.
        let (third_port, third_hits, _third_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()],
            Duration::ZERO,
        );
        let (second_port, second_hits, second_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{third_port}/hop2\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );
        let (first_port, first_hits, first_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{second_port}/hop1\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );
        let chain_policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_loopback_ports: vec![first_port],
            allow_download_loopback_ports: vec![second_port, third_port],
        };
        let (kind, msg) = execute_http(
            &chain_policy,
            &format!("http://127.0.0.1:{first_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("second cross-origin hop must be refused");
        assert_eq!(kind, TransportFailure::Policy);
        assert!(msg.contains("cross-origin redirect limit"), "{msg}");
        let _ = first_thread.join().expect("first joined");
        let _ = second_thread.join().expect("second joined");
        assert_eq!(first_hits.load(Ordering::SeqCst), 1);
        assert_eq!(second_hits.load(Ordering::SeqCst), 1);
        assert_eq!(third_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn blocks_redirect_to_disallowed_host_without_following() {
        let (target_port, target_hits, _target_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil".to_owned()],
            Duration::ZERO,
        );
        let (origin_port, origin_hits, origin_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/steal?sig=SECRET_SIG\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );

        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_loopback_ports: vec![origin_port],
            allow_download_loopback_ports: Vec::new(),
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
        assert_eq!(
            kind,
            TransportFailure::DisallowedOrigin(RefusedOrigin {
                scheme: "http".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: Some(target_port),
            })
        );
        assert!(!format!("{kind:?}").contains("SECRET_SIG"));
        assert!(msg.contains("HTTPS"), "{msg}");

        let _ = origin_thread.join().expect("origin server exited");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn blocks_cross_origin_redirect_for_post_or_request_with_body() {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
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
                allow_loopback_ports: vec![first_port],
                allow_download_loopback_ports: vec![second_port],
            };
            let mut headers = BTreeMap::new();
            headers.insert(
                "X-AgileBits-Session-ID".to_owned(),
                "sess-marker".to_owned(),
            );
            let (kind, _msg) = execute_http(
                &policy,
                &format!("http://127.0.0.1:{first_port}/write"),
                "POST",
                &headers,
                Some(b"write-body"),
            )
            .err()
            .expect("POST cross-origin redirect must be blocked even to allowed download origin");
            assert!(
                matches!(kind, TransportFailure::DisallowedOrigin(_)),
                "expected DisallowedOrigin for {status}, got {kind:?}"
            );

            let _ = first_thread.join().expect("first server joined");
            assert_eq!(first_hits.load(Ordering::SeqCst), 1);
            assert_eq!(second_hits.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn refused_origin_strips_userinfo_path_query_and_fragment() {
        let (origin_port, _, origin_thread) = spawn_scripted_server(
            vec![
                "HTTP/1.1 302 Found\r\nLocation: https://evil.example:8443/CANARY_PATH?X-Amz-Signature=CANARY_QUERY#CANARY_FRAG\r\nContent-Length: 0\r\n\r\n"
                    .to_owned(),
            ],
            Duration::ZERO,
        );
        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_loopback_ports: vec![origin_port],
            allow_download_loopback_ports: Vec::new(),
        };
        let (kind, _) = execute_http(
            &policy,
            &format!("http://127.0.0.1:{origin_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("external redirect must fail");
        let _ = origin_thread.join().expect("origin joined");
        assert!(
            matches!(kind, TransportFailure::DisallowedOrigin(_)),
            "expected DisallowedOrigin, got {kind:?}"
        );
        if let TransportFailure::DisallowedOrigin(origin) = kind {
            assert_eq!(origin.scheme, "https");
            assert_eq!(origin.host, "evil.example");
            assert_eq!(origin.port, Some(8443));
            let rendered = format!("{origin} {origin:?}");
            assert!(rendered.contains("https://evil.example:8443"));
            assert!(
                !rendered.contains("CANARY"),
                "leaked URL details: {rendered}"
            );
        }
    }

    #[test]
    fn blocks_redirect_to_external_https_host_and_downgrades() {
        for (location, expected_host) in [
            ("https://evil.example/steal?token=SECRET", "evil.example"),
            ("http://my.1password.com/downgrade", "my.1password.com"),
            ("https://my.b5staging.com/staging", "my.b5staging.com"),
            (
                "https://bucket.s3.amazonaws.com/file",
                "bucket.s3.amazonaws.com",
            ),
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
                allow_download_loopback_ports: Vec::new(),
            };
            let err = execute_http(
                &policy,
                &format!("http://127.0.0.1:{origin_port}/start"),
                "GET",
                &BTreeMap::new(),
                None,
            )
            .err();
            assert!(
                matches!(
                    err,
                    Some((TransportFailure::DisallowedOrigin(ref o), _)) if o.host == expected_host
                ),
                "redirect to {location} must report DisallowedOrigin({expected_host}), got {err:?}"
            );
            let _ = origin_thread.join().expect("origin joined");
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
            allow_download_loopback_ports: Vec::new(),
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
        let _ = loop_thread.join().expect("loop joined");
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
            allow_download_loopback_ports: Vec::new(),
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
        let _ = big_thread.join().expect("big joined");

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
            allow_download_loopback_ports: Vec::new(),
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
        let _ = slow_thread.join().expect("slow joined");
    }
}
