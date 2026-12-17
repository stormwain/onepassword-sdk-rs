//! Hardened outbound HTTP host functions for `core.wasm`.
//!
//! Shadows Extism's built-in `extism:host/env::{http_request, http_status_code, http_headers}`
//! functions with a transport that:
//! - enforces HTTPS on approved production 1Password API origins (`*.1password.{com,ca,eu}:443`)
//!   for all initial requests;
//! - disables automatic redirects in `ureq`, keeping every non-`ItemsFilesRead` call, every
//!   non-`GET` request, and every request with a body strictly same-origin (decided once from
//!   the original request before entering the redirect loop);
//! - permits `ItemsFilesRead` alone, on an initial bodyless `GET`, to follow at most one
//!   cross-origin redirect from a validated regional API origin (`*.1password.<region>:443`)
//!   to a strict subdomain of the matching regional user-content domain
//!   (`*.1passwordusercontent.<region>:443`, per `https://support.1password.com/ports-domains/`),
//!   clearing all request headers before sending a fresh bodyless `GET`;
//! - ignores environment proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`);
//! - bounds both total call duration and maximum response body size;
//! - records only fixed enum classifications, status codes, and hop counts in [`HttpState`] —
//!   never storing untrusted URLs, hostnames, schemes, paths, queries, or headers.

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
use crate::errors::{DestinationClass, TransportPhase, TransportReason};

/// Maximum number of total redirects permitted for a single HTTP request.
const MAX_REDIRECTS: usize = 5;

/// Maximum number of cross-origin content redirects permitted for `ItemsFilesRead`.
const MAX_CROSS_ORIGIN_DOWNLOAD_HOPS: usize = 1;

/// Default timeout when the plugin manifest has no remaining deadline.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// 1Password regional domain partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiRegion {
    Com,
    Ca,
    Eu,
}

impl ApiRegion {
    const fn content_parent(self) -> &'static str {
        match self {
            Self::Com => "1passwordusercontent.com",
            Self::Ca => "1passwordusercontent.ca",
            Self::Eu => "1passwordusercontent.eu",
        }
    }
}

/// Classified host-side HTTP transport failure (fixed enums only, zero untrusted strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportFailure {
    /// Request or redirect violated the transport policy.
    Policy {
        phase: TransportPhase,
        reason: TransportReason,
        destination: DestinationClass,
        status: u16,
        hop: u8,
    },
    /// Request or response read exceeded the call deadline.
    Timeout,
    /// DNS, TCP, TLS, or HTTP wire transport failed.
    Network,
    /// Response body exceeded the configured maximum byte limit.
    ResponseLimit,
}

/// Shared transport status and per-call operation eligibility recorded across host callbacks.
#[derive(Debug, Default)]
pub(crate) struct HttpState {
    last_status: u16,
    transport_error: Option<TransportFailure>,
    allow_file_download_redirect: bool,
}

impl HttpState {
    /// Starts a serialized WASM call with explicit operation eligibility.
    pub(crate) fn begin_call(&mut self, allow_file_download_redirect: bool) {
        self.last_status = 0;
        self.transport_error = None;
        self.allow_file_download_redirect = allow_file_download_redirect;
    }

    /// Resets per-HTTP-request status/error without touching current call eligibility.
    pub(crate) fn reset_http_attempt(&mut self) {
        self.last_status = 0;
        self.transport_error = None;
    }

    /// Clears call eligibility and returns `(last_status, transport_error)`.
    pub(crate) fn finish_call(&mut self) -> (u16, Option<TransportFailure>) {
        self.allow_file_download_redirect = false;
        (self.last_status, self.transport_error.take())
    }

    /// Unconditionally revokes file-download redirect eligibility.
    pub(crate) fn clear_call_eligibility(&mut self) {
        self.allow_file_download_redirect = false;
    }

    pub(crate) const fn allows_file_download_redirect(&self) -> bool {
        self.allow_file_download_redirect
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
    let allow_file_download = with_http_state(&user_data, |state| {
        state.reset_http_attempt();
        state.allows_file_download_redirect()
    })?;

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
                    state.transport_error = Some(TransportFailure::ResponseLimit);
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
    let policy = TransportPolicy::production(timeout, MESSAGE_LIMIT, allow_file_download);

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

fn classify_destination(url: &Url) -> DestinationClass {
    match url.host() {
        Some(Host::Domain(domain)) => {
            if is_subdomain_of(domain, "1password.com") {
                DestinationClass::ApiCom
            } else if is_subdomain_of(domain, "1password.ca") {
                DestinationClass::ApiCa
            } else if is_subdomain_of(domain, "1password.eu") {
                DestinationClass::ApiEu
            } else if is_subdomain_of(domain, "1passwordusercontent.com") {
                DestinationClass::ContentCom
            } else if is_subdomain_of(domain, "1passwordusercontent.ca") {
                DestinationClass::ContentCa
            } else if is_subdomain_of(domain, "1passwordusercontent.eu") {
                DestinationClass::ContentEu
            } else {
                DestinationClass::OtherDomain
            }
        }
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => DestinationClass::IpLiteral,
        None => DestinationClass::Unknown,
    }
}

fn api_region_of(host: &str) -> Option<ApiRegion> {
    if is_subdomain_of(host, "1password.com") {
        Some(ApiRegion::Com)
    } else if is_subdomain_of(host, "1password.ca") {
        Some(ApiRegion::Ca)
    } else if is_subdomain_of(host, "1password.eu") {
        Some(ApiRegion::Eu)
    } else {
        None
    }
}

fn content_region_of(host: &str) -> Option<ApiRegion> {
    if is_subdomain_of(host, "1passwordusercontent.com") {
        Some(ApiRegion::Com)
    } else if is_subdomain_of(host, "1passwordusercontent.ca") {
        Some(ApiRegion::Ca)
    } else if is_subdomain_of(host, "1passwordusercontent.eu") {
        Some(ApiRegion::Eu)
    } else {
        None
    }
}

fn is_subdomain_of(host: &str, parent: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return false;
    }
    let lowered = host.to_ascii_lowercase();
    let Some(prefix) = lowered.strip_suffix(&format!(".{parent}")) else {
        return false;
    };
    !prefix.is_empty() && prefix.split('.').all(is_valid_dns_label)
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

struct TransportPolicy {
    https_only: bool,
    timeout: Duration,
    max_response_bytes: usize,
    max_redirects: usize,
    allow_file_download_redirect: bool,
    #[cfg(test)]
    allow_loopback_ports: Vec<u16>,
    #[cfg(test)]
    allow_download_loopback_ports: Vec<u16>,
}

impl TransportPolicy {
    const fn production(
        timeout: Duration,
        max_response_bytes: usize,
        allow_file_download_redirect: bool,
    ) -> Self {
        Self {
            https_only: true,
            timeout,
            max_response_bytes,
            max_redirects: MAX_REDIRECTS,
            allow_file_download_redirect,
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

    fn validate_initial_url(
        &self,
        url: &Url,
    ) -> Result<Option<ApiRegion>, (TransportFailure, &'static str)> {
        let dest = classify_destination(url);
        let refuse = |reason, msg| {
            Err((
                TransportFailure::Policy {
                    phase: TransportPhase::Initial,
                    reason,
                    destination: dest,
                    status: 0,
                    hop: 0,
                },
                msg,
            ))
        };

        if !url.username().is_empty() || url.password().is_some() {
            return refuse(
                TransportReason::DisallowedUserinfo,
                "HTTP URL userinfo is not allowed",
            );
        }

        #[cfg(test)]
        if let Some(port) = url.port()
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && self.allow_loopback_ports.contains(&port)
        {
            return Ok(None);
        }

        if self.https_only && url.scheme() != "https" {
            return refuse(
                TransportReason::DisallowedScheme,
                "HTTP request must use HTTPS",
            );
        }
        if !matches!(url.port(), None | Some(443)) {
            return refuse(
                TransportReason::DisallowedPort,
                "HTTP request uses disallowed port",
            );
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return refuse(
                TransportReason::DisallowedHost,
                "HTTP request requires a domain host",
            );
        };
        let Some(region) = api_region_of(domain) else {
            return refuse(
                TransportReason::DisallowedHost,
                "HTTP request host is not allowed",
            );
        };
        Ok(Some(region))
    }

    fn validate_content_download_redirect(
        &self,
        url: &Url,
        source_region: Option<ApiRegion>,
        status: u16,
        hop: u8,
    ) -> Result<(), (TransportFailure, &'static str)> {
        let dest = classify_destination(url);
        let refuse = |reason, msg| {
            Err((
                TransportFailure::Policy {
                    phase: TransportPhase::Redirect,
                    reason,
                    destination: dest,
                    status,
                    hop,
                },
                msg,
            ))
        };

        if !url.username().is_empty() || url.password().is_some() {
            return refuse(
                TransportReason::DisallowedUserinfo,
                "HTTP redirect URL userinfo is not allowed",
            );
        }

        #[cfg(test)]
        if source_region.is_none()
            && let Some(port) = url.port()
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && self.allow_download_loopback_ports.contains(&port)
        {
            return Ok(());
        }

        if self.https_only && url.scheme() != "https" {
            return refuse(
                TransportReason::DisallowedScheme,
                "HTTP redirect must use HTTPS",
            );
        }
        if !matches!(url.port(), None | Some(443)) {
            return refuse(
                TransportReason::DisallowedPort,
                "HTTP redirect uses disallowed port",
            );
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return refuse(
                TransportReason::DisallowedHost,
                "HTTP redirect requires a domain host",
            );
        };
        let Some(region) = source_region else {
            return refuse(
                TransportReason::DisallowedHost,
                "HTTP redirect host is not allowed",
            );
        };
        if is_subdomain_of(domain, region.content_parent()) {
            return Ok(());
        }
        if content_region_of(domain).is_some() {
            return refuse(
                TransportReason::RegionMismatch,
                "HTTP download redirect crossed region boundary",
            );
        }
        refuse(
            TransportReason::DisallowedHost,
            "HTTP download redirect host is not allowed",
        )
    }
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
        let req = builder.body(bytes).map_err(|_| {
            (
                TransportFailure::Policy {
                    phase: TransportPhase::Initial,
                    reason: TransportReason::MalformedUrl,
                    destination: classify_destination(url),
                    status: 0,
                    hop: 0,
                },
                "HTTP request build failed",
            )
        })?;
        agent.run(req)
    } else {
        let req = builder.body(()).map_err(|_| {
            (
                TransportFailure::Policy {
                    phase: TransportPhase::Initial,
                    reason: TransportReason::MalformedUrl,
                    destination: classify_destination(url),
                    status: 0,
                    hop: 0,
                },
                "HTTP request build failed",
            )
        })?;
        agent.run(req)
    };
    result.map_err(|err| match err {
        ureq::Error::Timeout(_) => (TransportFailure::Timeout, "HTTP request timed out"),
        _ => (TransportFailure::Network, "HTTP transport error"),
    })
}

struct RequestState {
    url: Url,
    source_region: Option<ApiRegion>,
    method: String,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
    initial_bodyless_get: bool,
    cross_origin_hops: usize,
}

fn redirect_policy_err(
    reason: TransportReason,
    destination: DestinationClass,
    status: u16,
    hop: u8,
    msg: &'static str,
) -> (TransportFailure, &'static str) {
    (
        TransportFailure::Policy {
            phase: TransportPhase::Redirect,
            reason,
            destination,
            status,
            hop,
        },
        msg,
    )
}

fn apply_same_origin_redirect(
    state: &mut RequestState,
    next_url: Url,
    status: u16,
    hop: u8,
) -> Result<(), (TransportFailure, &'static str)> {
    if !next_url.username().is_empty() || next_url.password().is_some() {
        return Err(redirect_policy_err(
            TransportReason::DisallowedUserinfo,
            classify_destination(&next_url),
            status,
            hop,
            "HTTP redirect URL userinfo is not allowed",
        ));
    }
    if (status == 303 && state.method != "HEAD")
        || (matches!(status, 301 | 302) && state.method == "POST")
    {
        "GET".clone_into(&mut state.method);
        state.body = None;
        state.headers.retain(|k, _| {
            !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("content-type")
        });
    }
    state.url = next_url;
    Ok(())
}

fn apply_cross_origin_redirect(
    policy: &TransportPolicy,
    state: &mut RequestState,
    next_url: Url,
    status: u16,
    hop: u8,
) -> Result<(), (TransportFailure, &'static str)> {
    let dest = classify_destination(&next_url);
    if !policy.allow_file_download_redirect {
        return Err(redirect_policy_err(
            TransportReason::CrossOriginNotAllowed,
            dest,
            status,
            hop,
            "HTTP cross-origin redirect is not allowed for this operation",
        ));
    }
    if !state.initial_bodyless_get || state.method != "GET" || state.body.is_some() {
        return Err(redirect_policy_err(
            TransportReason::DisallowedMethodOrBody,
            dest,
            status,
            hop,
            "HTTP cross-origin redirect requires an initial bodyless GET",
        ));
    }
    if state.cross_origin_hops >= MAX_CROSS_ORIGIN_DOWNLOAD_HOPS {
        return Err(redirect_policy_err(
            TransportReason::RedirectLimit,
            dest,
            status,
            hop,
            "HTTP cross-origin redirect limit exceeded",
        ));
    }
    policy.validate_content_download_redirect(&next_url, state.source_region, status, hop)?;
    state.headers.clear();
    state.body = None;
    state.cross_origin_hops += 1;
    state.url = next_url;
    Ok(())
}

fn resolve_redirect(
    policy: &TransportPolicy,
    state: &mut RequestState,
    location_hdr: &ureq::http::HeaderValue,
    status: u16,
    hop: usize,
) -> Result<(), (TransportFailure, &'static str)> {
    let hop_u8 = u8::try_from(hop).unwrap_or(u8::MAX);
    if hop == policy.max_redirects {
        return Err(redirect_policy_err(
            TransportReason::RedirectLimit,
            classify_destination(&state.url),
            status,
            hop_u8,
            "HTTP redirect limit exceeded",
        ));
    }
    let location = location_hdr.to_str().map_err(|_| {
        redirect_policy_err(
            TransportReason::MalformedUrl,
            DestinationClass::Unknown,
            status,
            hop_u8,
            "HTTP redirect location invalid",
        )
    })?;
    let next_url = state.url.join(location).map_err(|_| {
        redirect_policy_err(
            TransportReason::MalformedUrl,
            DestinationClass::Unknown,
            status,
            hop_u8,
            "HTTP redirect URL invalid",
        )
    })?;

    if next_url.origin() == state.url.origin() {
        apply_same_origin_redirect(state, next_url, status, hop_u8)
    } else {
        apply_cross_origin_redirect(policy, state, next_url, status, hop_u8)
    }
}

fn execute_http(
    policy: &TransportPolicy,
    initial_url: &str,
    initial_method: &str,
    initial_headers: &BTreeMap<String, String>,
    initial_body: Option<&[u8]>,
) -> Result<HttpResponse, (TransportFailure, &'static str)> {
    let initial_parsed = Url::parse(initial_url).map_err(|_| {
        (
            TransportFailure::Policy {
                phase: TransportPhase::Initial,
                reason: TransportReason::MalformedUrl,
                destination: DestinationClass::Unknown,
                status: 0,
                hop: 0,
            },
            "HTTP request URL is invalid",
        )
    })?;
    let source_region = policy.validate_initial_url(&initial_parsed)?;

    let method = initial_method.to_ascii_uppercase();
    let body: Option<Vec<u8>> = initial_body.map(<[u8]>::to_vec);
    let initial_bodyless_get = method == "GET" && body.is_none();
    let mut state = RequestState {
        url: initial_parsed,
        source_region,
        method,
        headers: initial_headers.clone(),
        body,
        initial_bodyless_get,
        cross_origin_hops: 0,
    };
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
            &state.url,
            &state.method,
            &state.headers,
            state.body.as_deref(),
            remaining,
        )?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(location_hdr) = response.headers().get("location")
        {
            resolve_redirect(policy, &mut state, location_hdr, status, hop)?;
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

    Err((
        TransportFailure::Policy {
            phase: TransportPhase::Redirect,
            reason: TransportReason::RedirectLimit,
            destination: classify_destination(&state.url),
            status: 0,
            hop: u8::try_from(policy.max_redirects).unwrap_or(u8::MAX),
        },
        "HTTP redirect limit exceeded",
    ))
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
    fn production_policy_enforces_initial_api_and_matching_regional_content_domains() {
        let policy = TransportPolicy::production(Duration::from_secs(5), 1024, true);

        let pairs = [
            (
                "https://my.1password.com/api/v1/files",
                "https://d.1passwordusercontent.com/dl",
                [
                    "https://d.1passwordusercontent.ca/dl",
                    "https://d.1passwordusercontent.eu/dl",
                ],
            ),
            (
                "https://b5.1password.ca/api/v1/files",
                "https://d.1passwordusercontent.ca/dl",
                [
                    "https://d.1passwordusercontent.com/dl",
                    "https://d.1passwordusercontent.eu/dl",
                ],
            ),
            (
                "https://sub.b5.1password.eu:443/api/v1/files",
                "https://d.1passwordusercontent.eu:443/dl",
                [
                    "https://d.1passwordusercontent.com/dl",
                    "https://d.1passwordusercontent.ca/dl",
                ],
            ),
        ];

        for (api_url, good_content, wrong_regions) in pairs {
            let api = Url::parse(api_url).expect("parse api url");
            let region = policy
                .validate_initial_url(&api)
                .expect("api url must be allowed");
            assert!(region.is_some());

            let content = Url::parse(good_content).expect("parse content url");
            assert!(
                policy.validate_initial_url(&content).is_err(),
                "content domain must be rejected as initial request: {good_content}"
            );
            assert!(
                policy
                    .validate_content_download_redirect(&content, region, 302, 0)
                    .is_ok(),
                "matching regional content domain must be allowed: {good_content}"
            );

            for wrong in wrong_regions {
                let wrong_url = Url::parse(wrong).expect("parse wrong region url");
                let err = policy
                    .validate_content_download_redirect(&wrong_url, region, 302, 0)
                    .expect_err("regional mismatch must be rejected");
                assert!(
                    matches!(
                        err.0,
                        TransportFailure::Policy {
                            reason: TransportReason::RegionMismatch,
                            ..
                        }
                    ),
                    "expected RegionMismatch for {wrong}, got {:?}",
                    err.0
                );
            }

            // API-to-API cross-origin redirect must also be refused.
            let other_api = Url::parse("https://other.1password.com/api").expect("other api");
            assert!(
                policy
                    .validate_content_download_redirect(&other_api, region, 302, 0)
                    .is_err()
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
            "https://127.0.0.1/api",
            "https://my.1password.com./api",
            "https://-bad.1password.com/api",
            "https://bad..1password.com/api",
        ] {
            let url = Url::parse(bad).expect("parse bad url");
            assert!(policy.validate_initial_url(&url).is_err(), "initial {bad}");
            assert!(
                policy
                    .validate_content_download_redirect(&url, Some(ApiRegion::Com), 302, 0)
                    .is_err(),
                "download {bad}"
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
    fn file_download_relative_then_content_hop_strips_all_headers() {
        let (download_port, download_hits, download_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ndoc\0file\n".to_owned()],
            Duration::ZERO,
        );
        let (api_port, api_hits, api_thread) = spawn_scripted_server(
            vec![
                "HTTP/1.1 302 Found\r\nLocation: /api/v1/files/1/download\r\nContent-Length: 0\r\n\r\n"
                    .to_owned(),
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{download_port}/dl?sig=presigned\r\nContent-Length: 0\r\n\r\n"
                ),
            ],
            Duration::ZERO,
        );

        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_file_download_redirect: true,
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
        .expect("ItemsFilesRead bodyless GET redirect to content origin must succeed");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"doc\0file\n");

        let _ = api_thread.join().expect("api joined");
        let download_reqs = download_thread.join().expect("download joined");
        assert_eq!(api_hits.load(Ordering::SeqCst), 2);
        assert_eq!(download_hits.load(Ordering::SeqCst), 1);
        let raw_req = download_reqs[0].to_ascii_lowercase();
        assert!(raw_req.starts_with("get /dl?sig=presigned "));
        for forbidden in [
            "authorization",
            "cookie",
            "x-agilebits",
            "op-throttling-token",
            "x-custom-secret",
            "secret_",
        ] {
            assert!(
                !raw_req.contains(forbidden),
                "download hop leaked {forbidden}: {raw_req}"
            );
        }
    }

    #[test]
    fn non_file_read_operation_cannot_leave_origin_even_for_bodyless_get() {
        let (download_port, download_hits, _download_thread) = spawn_scripted_server(
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()],
            Duration::ZERO,
        );
        let (api_port, api_hits, api_thread) = spawn_scripted_server(
            vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{download_port}/dl\r\nContent-Length: 0\r\n\r\n"
            )],
            Duration::ZERO,
        );
        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_file_download_redirect: false,
            allow_loopback_ports: vec![api_port],
            allow_download_loopback_ports: vec![download_port],
        };
        let (failure, _) = execute_http(
            &policy,
            &format!("http://127.0.0.1:{api_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("non-ItemsFilesRead call must not cross origins");
        assert!(matches!(
            failure,
            TransportFailure::Policy {
                reason: TransportReason::CrossOriginNotAllowed,
                ..
            }
        ));
        let _ = api_thread.join().expect("api joined");
        assert_eq!(api_hits.load(Ordering::SeqCst), 1);
        assert_eq!(download_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn original_write_cannot_cross_origin_after_same_origin_301_302_303() {
        for (original, first_code) in [("POST", 301), ("POST", 302), ("POST", 303), ("PUT", 303)] {
            let (content_port, content_hits, _content_thread) = spawn_scripted_server(
                vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()],
                Duration::ZERO,
            );
            let (api_port, api_hits, api_thread) = spawn_scripted_server(
                vec![
                    format!(
                        "HTTP/1.1 {first_code} Redirect\r\nLocation: /second\r\nContent-Length: 0\r\n\r\n"
                    ),
                    format!(
                        "HTTP/1.1 307 Redirect\r\nLocation: http://127.0.0.1:{content_port}/dl\r\nContent-Length: 0\r\n\r\n"
                    ),
                ],
                Duration::ZERO,
            );
            let policy = TransportPolicy {
                https_only: true,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
                max_redirects: 5,
                allow_file_download_redirect: true,
                allow_loopback_ports: vec![api_port],
                allow_download_loopback_ports: vec![content_port],
            };
            let (failure, _) = execute_http(
                &policy,
                &format!("http://127.0.0.1:{api_port}/start"),
                original,
                &BTreeMap::from([("X-Review".to_owned(), "marker".to_owned())]),
                Some(b"write-body"),
            )
            .err()
            .expect("original write must never cross origin after same-origin rewrite");
            assert!(
                matches!(
                    failure,
                    TransportFailure::Policy {
                        reason: TransportReason::DisallowedMethodOrBody,
                        ..
                    }
                ),
                "unexpected failure for {original}/{first_code}: {failure:?}"
            );
            let _ = api_thread.join().expect("api joined");
            assert_eq!(api_hits.load(Ordering::SeqCst), 2);
            assert_eq!(content_hits.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn head_get_with_body_and_api_to_api_cannot_cross_origin() {
        for (method, body, target_is_api) in [
            ("HEAD", None, false),
            ("GET", Some(&b""[..]), false),
            ("GET", Some(&b"x"[..]), false),
            ("GET", None, true),
        ] {
            let (other_port, other_hits, _other_thread) = spawn_scripted_server(
                vec!["HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()],
                Duration::ZERO,
            );
            let (api_port, api_hits, api_thread) = spawn_scripted_server(
                vec![format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other_port}/dl\r\nContent-Length: 0\r\n\r\n"
                )],
                Duration::ZERO,
            );
            let mut policy = TransportPolicy {
                https_only: true,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
                max_redirects: 5,
                allow_file_download_redirect: true,
                allow_loopback_ports: vec![api_port],
                allow_download_loopback_ports: Vec::new(),
            };
            if target_is_api {
                policy.allow_loopback_ports.push(other_port);
            } else {
                policy.allow_download_loopback_ports.push(other_port);
            }
            let outcome = execute_http(
                &policy,
                &format!("http://127.0.0.1:{api_port}/start"),
                method,
                &BTreeMap::new(),
                body,
            );
            assert!(
                outcome.is_err(),
                "must refuse method={method} has_body={} target_is_api={target_is_api}",
                body.is_some()
            );
            let _ = api_thread.join().expect("api joined");
            assert_eq!(api_hits.load(Ordering::SeqCst), 1);
            assert_eq!(other_hits.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn cross_origin_download_redirect_is_capped_at_one_hop() {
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
            allow_file_download_redirect: true,
            allow_loopback_ports: vec![first_port],
            allow_download_loopback_ports: vec![second_port, third_port],
        };
        let (failure, _) = execute_http(
            &chain_policy,
            &format!("http://127.0.0.1:{first_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("second cross-origin hop must be refused");
        assert!(matches!(
            failure,
            TransportFailure::Policy {
                reason: TransportReason::RedirectLimit,
                ..
            }
        ));
        let _ = first_thread.join().expect("first joined");
        let _ = second_thread.join().expect("second joined");
        assert_eq!(first_hits.load(Ordering::SeqCst), 1);
        assert_eq!(second_hits.load(Ordering::SeqCst), 1);
        assert_eq!(third_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn refused_origin_diagnostics_never_echo_untrusted_host_scheme_or_url() {
        let policy = TransportPolicy::production(Duration::from_secs(2), 1024, true);
        for input in [
            "https://markerabc.example.invalid/file",
            "markerabc://example.invalid/file",
            "https://user:markerabc@example.invalid:8443/markerabc?sig=markerabc#markerabc",
        ] {
            let (failure, _) = policy
                .validate_initial_url(&Url::parse(input).expect("parse url"))
                .expect_err("must refuse");
            let err = crate::errors::classify_error("markerabc", 0, Some(failure));
            let combined = format!("{err} {err:?} {err:#?}");
            assert!(
                !combined.contains("markerabc"),
                "diagnostics leaked marker for {input}: {combined}"
            );
        }
    }

    #[test]
    fn same_origin_303_preserves_head_method() {
        let (port, hits, thread) = spawn_scripted_server(
            vec![
                "HTTP/1.1 303 See Other\r\nLocation: /after\r\nContent-Length: 0\r\n\r\n"
                    .to_owned(),
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(),
            ],
            Duration::ZERO,
        );
        let policy = TransportPolicy {
            https_only: true,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            max_redirects: 5,
            allow_file_download_redirect: false,
            allow_loopback_ports: vec![port],
            allow_download_loopback_ports: Vec::new(),
        };
        let resp = execute_http(
            &policy,
            &format!("http://127.0.0.1:{port}/start"),
            "HEAD",
            &BTreeMap::new(),
            None,
        )
        .expect("same-origin 303 on HEAD must succeed");
        assert_eq!(resp.status, 200);
        let reqs = thread.join().expect("server joined");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(reqs[1].starts_with("HEAD /after "), "{}", reqs[1]);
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
            allow_file_download_redirect: false,
            allow_loopback_ports: vec![loop_port],
            allow_download_loopback_ports: Vec::new(),
        };
        let (failure, _) = execute_http(
            &loop_policy,
            &format!("http://127.0.0.1:{loop_port}/start"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("redirect loop must stop");
        assert!(matches!(
            failure,
            TransportFailure::Policy {
                reason: TransportReason::RedirectLimit,
                ..
            }
        ));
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
            allow_file_download_redirect: false,
            allow_loopback_ports: vec![big_port],
            allow_download_loopback_ports: Vec::new(),
        };
        let (failure, _) = execute_http(
            &cap_policy,
            &format!("http://127.0.0.1:{big_port}/big"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("oversized response must fail");
        assert_eq!(failure, TransportFailure::ResponseLimit);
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
            allow_file_download_redirect: false,
            allow_loopback_ports: vec![slow_port],
            allow_download_loopback_ports: Vec::new(),
        };
        let (failure, _) = execute_http(
            &timeout_policy,
            &format!("http://127.0.0.1:{slow_port}/slow"),
            "GET",
            &BTreeMap::new(),
            None,
        )
        .err()
        .expect("slow response must time out");
        assert_eq!(failure, TransportFailure::Timeout);
        let _ = slow_thread.join().expect("slow joined");
    }
}
