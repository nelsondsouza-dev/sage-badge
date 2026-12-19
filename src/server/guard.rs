//! Security middleware: response hardening headers plus host/origin guards.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::extract::Request;
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use super::http::refusal_response;
use super::CSP;
use crate::error::Refusal;
use crate::passkey::{is_tailnet_ip, is_tailnet_ipv4, is_tailnet_ipv6};

pub(super) async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    response
}

pub(super) async fn request_guard(request: Request, next: Next) -> Response {
    if let Some(host_header) = request.headers().get(header::HOST) {
        let allowed = host_header
            .to_str()
            .ok()
            .and_then(normalize_host)
            .is_some_and(|host| is_allowed_host(&host));
        if !allowed {
            return refusal_response(
                StatusCode::FORBIDDEN,
                &Refusal::new(
                    "invalid_host",
                    "the Host header is not a loopback or tailnet host",
                    "send the request to 127.0.0.1, localhost, [::1], or a *.ts.net tailnet host",
                ),
                &[],
            );
        }
    }

    if is_mutating(request.method()) {
        let refusal = request
            .headers()
            .get(header::ORIGIN)
            .map(|value| (value, true))
            .or_else(|| {
                request
                    .headers()
                    .get(header::REFERER)
                    .map(|value| (value, false))
            })
            .and_then(|(value, is_origin)| {
                let shown = value.to_str().unwrap_or("<invalid>");
                if origin_allowed(value.to_str().unwrap_or_default()) {
                    None
                } else if is_origin {
                    Some(cross_site_refusal(shown, "Origin"))
                } else {
                    Some(cross_site_refusal(shown, "Referer"))
                }
            });
        if let Some(refusal) = refusal {
            return refusal_response(StatusCode::FORBIDDEN, &refusal, &[]);
        }
    }

    next.run(request).await
}

fn is_mutating(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::DELETE)
}

fn cross_site_refusal(value: &str, source: &str) -> Refusal {
    Refusal::new(
        "cross_site_origin",
        format!("cross-site {source} '{value}' is not allowed"),
        "send mutating requests from localhost or the owner's tailnet origin",
    )
}

/// Strip an optional port (and IPv6 brackets) from a `Host` value.
fn normalize_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let host = if let Some(rest) = raw.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        inner
    } else if raw.matches(':').count() >= 2 {
        raw
    } else if let Some((name, port)) = raw.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            name
        } else {
            raw
        }
    } else {
        raw
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn is_allowed_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST || is_tailnet_ipv4(ip),
            IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST || is_tailnet_ipv6(ip),
        };
    }
    is_tailnet_dns(host)
}

fn is_tailnet_dns(host: &str) -> bool {
    host.strip_suffix(".ts.net")
        .is_some_and(|label| !label.is_empty() && !label.contains('/'))
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.parse::<IpAddr>().is_ok_and(|ip| {
            ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
        })
}

fn origin_allowed(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let Some(authority) = rest.split('/').next() else {
        return false;
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Some(host) = normalize_host(authority) else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("http") {
        return is_loopback_host(&host);
    }
    if scheme.eq_ignore_ascii_case("https") {
        return is_loopback_host(&host)
            || is_tailnet_dns(&host)
            || host.parse::<IpAddr>().is_ok_and(is_tailnet_ip);
    }
    false
}
