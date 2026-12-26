use i_leaked_it_lib::test_server::{TestServer, CSP, MAX_RESULT_BODY_BYTES, TOKEN_HEADER};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    ureq::Agent::new_with_config(config)
}

fn into_reply(mut response: ureq::http::Response<ureq::Body>) -> Reply {
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let body = response.body_mut().read_to_string().unwrap_or_default();
    Reply {
        status,
        headers,
        body,
    }
}

fn get(agent: &ureq::Agent, url: &str) -> Reply {
    let response = agent.get(url).call().expect("GET should complete");
    into_reply(response)
}

fn get_with_headers(agent: &ureq::Agent, url: &str, extra: &[(&str, &str)]) -> Reply {
    let mut request = agent.get(url);
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let response = request.call().expect("GET should complete");
    into_reply(response)
}

fn post(agent: &ureq::Agent, url: &str, token: Option<&str>, body: &str) -> u16 {
    let mut request = agent.post(url);
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    let response = request.send(body).expect("POST should complete");
    response.status().as_u16()
}

fn assert_page_headers(reply: &Reply) {
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("Content-Security-Policy"), Some(CSP));
    assert_eq!(
        reply.header("Content-Security-Policy"),
        Some("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'")
    );
    assert_eq!(reply.header("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(reply.header("Referrer-Policy"), Some("no-referrer"));
    assert_eq!(reply.header("Cache-Control"), Some("no-store"));
}

fn port_refuses_connections(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(500)).is_err()
}

fn wait_until_refused(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if port_refuses_connections(port) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("port {port} still accepts connections after stop");
}

fn non_loopback_ipv4() -> Option<Ipv4Addr> {
    // UDP connect only selects a route; it sends no packets.
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) if !address.is_loopback() && !address.is_unspecified() => Some(address),
        _ => None,
    }
}

#[test]
fn test_server_token_is_128_bit_lowercase_hex_and_the_url_uses_a_fragment() {
    let first = TestServer::start(None).expect("server starts");
    let second = TestServer::start(None).expect("second server starts");

    for server in [&first, &second] {
        let token = server.token();
        assert_eq!(token.len(), 32, "token must be 128 bits as hex");
        assert!(token
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)));
        assert_eq!(
            server.url(),
            format!("http://127.0.0.1:{}/#{}", server.port(), token)
        );
    }
    assert_ne!(first.token(), second.token());
    assert_ne!(first.port(), second.port());
}

#[test]
fn test_server_serves_the_page_script_and_style_with_security_headers() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let base = format!("http://127.0.0.1:{}", server.port());

    let page = get(&agent, &format!("{base}/"));
    assert_page_headers(&page);
    assert!(page
        .header("Content-Type")
        .unwrap_or("")
        .starts_with("text/html"));
    assert!(page.body.contains("/page.js"));
    assert!(page.body.contains("I Leaked It"));
    assert!(!page.body.contains(server.token()));

    let script = get(&agent, &format!("{base}/page.js"));
    assert_page_headers(&script);
    assert!(script
        .header("Content-Type")
        .unwrap_or("")
        .contains("javascript"));
    assert!(!script.body.contains(server.token()));

    let style = get(&agent, &format!("{base}/style.css"));
    assert_page_headers(&style);
    assert!(style
        .header("Content-Type")
        .unwrap_or("")
        .starts_with("text/css"));
    assert!(!style.body.contains(server.token()));
}

#[test]
fn test_server_config_reports_the_stun_url_or_null() {
    let agent = agent();

    let offline = TestServer::start(None).expect("server starts");
    let reply = get(
        &agent,
        &format!("http://127.0.0.1:{}/config", offline.port()),
    );
    assert_eq!(reply.status, 200);
    assert!(reply
        .header("Content-Type")
        .unwrap_or("")
        .starts_with("application/json"));
    assert_eq!(reply.header("Cache-Control"), Some("no-store"));
    let json: serde_json::Value = serde_json::from_str(&reply.body).expect("valid JSON");
    assert_eq!(json, serde_json::json!({ "stunUrl": null }));
    assert!(!reply.body.contains(offline.token()));

    let online = TestServer::start(Some("stun:stun.cloudflare.com:3478".to_string()))
        .expect("server starts");
    let reply = get(
        &agent,
        &format!("http://127.0.0.1:{}/config", online.port()),
    );
    assert_eq!(reply.status, 200);
    let json: serde_json::Value = serde_json::from_str(&reply.body).expect("valid JSON");
    assert_eq!(
        json,
        serde_json::json!({ "stunUrl": "stun:stun.cloudflare.com:3478" })
    );
}

#[test]
fn test_server_unknown_paths_and_wrong_methods_return_404() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let base = format!("http://127.0.0.1:{}", server.port());

    assert_eq!(get(&agent, &format!("{base}/nope")).status, 404);
    assert_eq!(get(&agent, &format!("{base}/result")).status, 404);
    assert_eq!(get(&agent, &format!("{base}/favicon.ico")).status, 404);
    assert_eq!(post(&agent, &format!("{base}/"), None, "{}"), 404);
    assert_eq!(post(&agent, &format!("{base}/config"), None, "{}"), 404);
    assert!(server.wait_for_result(Duration::from_millis(50)).is_none());
}

#[test]
fn test_server_result_requires_the_scan_token() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let url = format!("http://127.0.0.1:{}/result", server.port());

    assert_eq!(post(&agent, &url, None, r#"{"userAgent":"x"}"#), 403);
    assert_eq!(
        post(&agent, &url, Some("wrong-token"), r#"{"userAgent":"x"}"#),
        403
    );
    assert_eq!(post(&agent, &url, Some(""), r#"{"userAgent":"x"}"#), 403);
    let wrong_length = "0".repeat(server.token().len() - 1);
    assert_eq!(post(&agent, &url, Some(&wrong_length), "{}"), 403);
    assert!(server.wait_for_result(Duration::from_millis(50)).is_none());
}

#[test]
fn test_server_result_rejects_bad_json_and_keeps_waiting() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let url = format!("http://127.0.0.1:{}/result", server.port());
    let token = server.token();

    assert_eq!(post(&agent, &url, Some(token), "not json"), 400);
    assert_eq!(post(&agent, &url, Some(token), ""), 400);
    assert!(server.wait_for_result(Duration::from_millis(50)).is_none());

    assert_eq!(
        post(
            &agent,
            &url,
            Some(token),
            r#"{"userAgent":"TestBrowser/1.0","threads":8}"#
        ),
        204
    );
    let result = server
        .wait_for_result(Duration::from_secs(1))
        .expect("result arrives");
    assert_eq!(
        result,
        serde_json::json!({ "userAgent": "TestBrowser/1.0", "threads": 8 })
    );
}

#[test]
fn test_server_result_accepts_one_post_and_rejects_the_second_with_409() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let url = format!("http://127.0.0.1:{}/result", server.port());
    let token = server.token();

    assert_eq!(
        post(&agent, &url, Some(token), r#"{"userAgent":"first"}"#),
        204
    );
    assert_eq!(
        post(&agent, &url, Some(token), r#"{"userAgent":"second"}"#),
        409
    );
    // A wrong token is still rejected with 403, not 409.
    assert_eq!(post(&agent, &url, Some("bad"), "{}"), 403);
    let result = server
        .wait_for_result(Duration::from_secs(1))
        .expect("first result is kept");
    assert_eq!(result, serde_json::json!({ "userAgent": "first" }));
}

#[test]
fn test_server_result_over_64_kib_returns_413_and_keeps_waiting() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let url = format!("http://127.0.0.1:{}/result", server.port());
    let token = server.token();

    let oversized = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_RESULT_BODY_BYTES));
    assert!(oversized.len() > MAX_RESULT_BODY_BYTES);
    assert_eq!(post(&agent, &url, Some(token), &oversized), 413);
    assert!(server.wait_for_result(Duration::from_millis(50)).is_none());

    assert_eq!(post(&agent, &url, Some(token), r#"{"ok":true}"#), 204);
    let result = server
        .wait_for_result(Duration::from_secs(1))
        .expect("result arrives after the rejected oversized post");
    assert_eq!(result, serde_json::json!({ "ok": true }));
}

#[test]
fn test_server_request_headers_are_captured_without_cookie_or_authorization() {
    let server = TestServer::start(None).expect("server starts");
    assert!(server.request_headers().is_none());
    let agent = agent();
    let url = format!("http://127.0.0.1:{}/", server.port());

    let reply = get_with_headers(
        &agent,
        &url,
        &[
            ("User-Agent", "TestBrowser/1.0"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("DNT", "1"),
            ("Cookie", "session=secret-cookie"),
            ("Authorization", "Bearer secret-auth"),
            ("Proxy-Authorization", "Basic secret-proxy"),
            ("X-Custom", "hello"),
        ],
    );
    assert_eq!(reply.status, 200);

    let captured = server.request_headers().expect("headers captured");
    let find = |name: &str| {
        captured
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(find("User-Agent"), Some("TestBrowser/1.0"));
    assert_eq!(find("Accept-Language"), Some("en-US,en;q=0.9"));
    assert_eq!(find("DNT"), Some("1"));
    assert_eq!(find("X-Custom"), Some("hello"));

    for (field, value) in &captured {
        for secret in ["cookie", "authorization", "proxy-authorization"] {
            assert!(
                !field.eq_ignore_ascii_case(secret),
                "secret header {field} was stored"
            );
        }
        assert!(!value.contains("secret"), "secret value was stored");
    }
    let all = format!("{captured:?}");
    assert!(!all.contains(server.token()));
}

#[test]
fn test_server_wait_for_result_returns_none_after_the_timeout() {
    let server = TestServer::start(None).expect("server starts");
    let started = Instant::now();
    let result = server.wait_for_result(Duration::from_millis(120));
    let elapsed = started.elapsed();
    assert!(result.is_none());
    assert!(elapsed >= Duration::from_millis(100), "returned too early");
    assert!(elapsed < Duration::from_secs(2), "waited too long");
}

#[test]
fn test_server_stop_closes_the_listening_port() {
    let mut server = TestServer::start(None).expect("server starts");
    let agent = agent();
    let port = server.port();
    assert_eq!(
        get(&agent, &format!("http://127.0.0.1:{port}/")).status,
        200
    );

    server.stop();
    wait_until_refused(port);
}

#[test]
fn test_server_drop_closes_the_listening_port() {
    let port = {
        let server = TestServer::start(None).expect("server starts");
        let agent = agent();
        let port = server.port();
        assert_eq!(
            get(&agent, &format!("http://127.0.0.1:{port}/")).status,
            200
        );
        port
    };
    wait_until_refused(port);
}

#[test]
fn test_server_binds_to_loopback_only() {
    let server = TestServer::start(None).expect("server starts");
    let agent = agent();
    assert!(server.url().starts_with("http://127.0.0.1:"));
    assert_eq!(
        get(&agent, &format!("http://127.0.0.1:{}/", server.port())).status,
        200
    );

    if let Some(address) = non_loopback_ipv4() {
        let target = SocketAddr::new(IpAddr::V4(address), server.port());
        assert!(
            TcpStream::connect_timeout(&target, Duration::from_millis(700)).is_err(),
            "server must not accept connections on {address}"
        );
    }
}
