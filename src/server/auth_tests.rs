use std::net::SocketAddr;

use axum::http::{HeaderMap, HeaderValue};

use super::{is_https_request, remote_ip};

#[test]
fn missing_connect_info_is_refused_instead_of_defaulting_to_loopback() {
    let refusal = remote_ip(None).expect_err("missing ConnectInfo must be refused");
    assert_eq!(refusal.code, "missing_connect_info");
}

#[test]
fn present_connect_info_uses_the_peer_ip() {
    let addr: SocketAddr = "100.64.1.2:5555".parse().expect("socket address parses");
    let ip = remote_ip(Some(addr)).expect("present ConnectInfo is accepted");
    assert_eq!(ip.to_string(), "100.64.1.2");
}

#[test]
fn https_is_detected_from_forwarded_proto_only() {
    let mut headers = HeaderMap::new();
    assert!(!is_https_request(&headers));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    assert!(is_https_request(&headers));

    let mut forwarded = HeaderMap::new();
    forwarded.insert(
        "forwarded",
        HeaderValue::from_static("for=100.64.1.2;proto=https"),
    );
    assert!(is_https_request(&forwarded));
}

#[test]
fn cookie_session_secret_skips_unrelated_and_empty_cookies() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_static(
            "malformed_no_eq; other=val; sage_badge_session=   ; __Host-sage_badge_session=tok-1",
        ),
    );
    assert_eq!(
        super::cookie_session_secret(&headers)
            .as_ref()
            .map(crate::secret::Secret::expose),
        Some("tok-1")
    );

    let mut none_headers = HeaderMap::new();
    none_headers.insert(
        "cookie",
        HeaderValue::from_static("malformed_no_eq; other=val; sage_badge_session="),
    );
    assert!(super::cookie_session_secret(&none_headers).is_none());
}
