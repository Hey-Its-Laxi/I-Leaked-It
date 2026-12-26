//! Loopback HTTP server for the browser test page.
//!
//! Binds 127.0.0.1 on an OS-assigned port only, accepts one valid result per
//! scan, and writes no request log. The scan token is never logged or echoed.

use serde_json::Value;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

/// Strict Content-Security-Policy for the test page, scripts, and styles.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'";
/// Largest accepted `POST /result` body.
pub const MAX_RESULT_BODY_BYTES: usize = 64 * 1024;
/// Header that carries the scan token on `POST /result`.
pub const TOKEN_HEADER: &str = "X-Scan-Token";

const INDEX_HTML: &str = include_str!("../test-page/index.html");
const PAGE_JS: &str = include_str!("../test-page/page.js");
const STYLE_CSS: &str = include_str!("../test-page/style.css");
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// A running test server. Stops its thread and closes its socket on drop.
pub struct TestServer {
    port: u16,
    token: String,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    stop: AtomicBool,
    token: String,
    stun_url: Option<String>,
    headers: Mutex<Option<Vec<(String, String)>>>,
    result: Mutex<Option<Value>>,
    result_ready: Condvar,
}

impl TestServer {
    /// Starts the server on `127.0.0.1:0` with a fresh 128-bit token.
    ///
    /// `stun_url` is served from `/config`; `None` tells the page to skip WebRTC.
    pub fn start(stun_url: Option<String>) -> Result<Self, String> {
        let mut token_bytes = [0u8; 16];
        getrandom::fill(&mut token_bytes)
            .map_err(|error| format!("could not generate a scan token: {error}"))?;
        let token: String = token_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let server = Server::http("127.0.0.1:0")
            .map_err(|error| format!("could not start the local test server: {error}"))?;
        let port = server
            .server_addr()
            .to_ip()
            .ok_or_else(|| "the local test server is not bound to an IP address".to_string())?
            .port();

        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            token: token.clone(),
            stun_url,
            headers: Mutex::new(None),
            result: Mutex::new(None),
            result_ready: Condvar::new(),
        });
        let thread_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("test-server".to_string())
            .spawn(move || run(server, &thread_shared))
            .map_err(|error| format!("could not start the test server thread: {error}"))?;

        Ok(TestServer {
            port,
            token,
            shared,
            thread: Some(thread),
        })
    }

    /// The OS-assigned loopback port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The URL to open. The token is in the fragment, which browsers do not send.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#{}", self.port, self.token)
    }

    /// The per-run token. Only the backend compares it; never log it.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Raw request headers from the last `GET /`, with secrets removed.
    pub fn request_headers(&self) -> Option<Vec<(String, String)>> {
        self.shared
            .headers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Waits up to `timeout` for the one accepted browser result.
    pub fn wait_for_result(&self, timeout: Duration) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        let mut slot = self
            .shared
            .result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(value) = slot.as_ref() {
                return Some(value.clone());
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            let (next, waited) = self
                .shared
                .result_ready
                .wait_timeout(slot, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot = next;
            if waited.timed_out() && slot.is_none() {
                return None;
            }
        }
    }

    /// Stops the server thread and closes the listening socket. Safe to call twice.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(server: Server, shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        match server.recv_timeout(POLL_INTERVAL) {
            Ok(Some(request)) => handle_request(request, shared),
            Ok(None) => {}
            Err(_) => break,
        }
    }
}

fn handle_request(request: Request, shared: &Shared) {
    let url = request.url().to_string();
    let path = url.split(['?', '#']).next().unwrap_or("");

    match (request.method(), path) {
        (Method::Get, "/") => {
            shared.store_headers(request.headers());
            respond_with(request, INDEX_HTML, "text/html; charset=utf-8");
        }
        (Method::Get, "/page.js") => {
            respond_with(request, PAGE_JS, "text/javascript; charset=utf-8");
        }
        (Method::Get, "/style.css") => {
            respond_with(request, STYLE_CSS, "text/css; charset=utf-8");
        }
        (Method::Get, "/config") => {
            let config = serde_json::json!({ "stunUrl": shared.stun_url });
            respond_with(
                request,
                &config.to_string(),
                "application/json; charset=utf-8",
            );
        }
        (Method::Post, "/result") => handle_result(request, shared),
        _ => {
            let _ = request.respond(Response::empty(404));
        }
    }
}

fn handle_result(mut request: Request, shared: &Shared) {
    let provided = request
        .headers()
        .iter()
        .find(|header| {
            header
                .field
                .as_str()
                .as_str()
                .eq_ignore_ascii_case(TOKEN_HEADER)
        })
        .map(|header| header.value.as_str().to_string());

    let authorized = provided
        .as_deref()
        .is_some_and(|value| tokens_match(value, &shared.token));
    if !authorized {
        let _ = request.respond(Response::empty(403));
        return;
    }

    if shared.has_result() {
        let _ = request.respond(Response::empty(409));
        return;
    }

    if request
        .body_length()
        .is_some_and(|length| length > MAX_RESULT_BODY_BYTES)
    {
        let _ = request.respond(Response::empty(413));
        return;
    }

    let mut body = Vec::new();
    let read_result = {
        let reader = request.as_reader();
        reader
            .take((MAX_RESULT_BODY_BYTES + 1) as u64)
            .read_to_end(&mut body)
    };
    if read_result.is_err() {
        let _ = request.respond(Response::empty(400));
        return;
    }
    if body.len() > MAX_RESULT_BODY_BYTES {
        let _ = request.respond(Response::empty(413));
        return;
    }

    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            let _ = request.respond(Response::empty(400));
            return;
        }
    };

    let accepted = shared.store_result(value);
    if accepted {
        let _ = request.respond(Response::empty(204));
    } else {
        let _ = request.respond(Response::empty(409));
    }
}

impl Shared {
    fn has_result(&self) -> bool {
        self.result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Stores the first result only. Returns false if a result already exists.
    fn store_result(&self, value: Value) -> bool {
        let mut slot = self
            .result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return false;
        }
        *slot = Some(value);
        drop(slot);
        self.result_ready.notify_all();
        true
    }

    fn store_headers(&self, headers: &[Header]) {
        let captured: Vec<(String, String)> = headers
            .iter()
            .filter(|header| !is_redacted_header(header.field.as_str().as_str()))
            .map(|header| {
                (
                    header.field.as_str().as_str().to_string(),
                    header.value.as_str().to_string(),
                )
            })
            .collect();
        *self
            .headers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(captured);
    }
}

fn is_redacted_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

// Compares equal-length secrets without an early exit on the first mismatch.
fn tokens_match(provided: &str, expected: &str) -> bool {
    let provided = provided.as_bytes();
    let expected = expected.as_bytes();
    if provided.len() != expected.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in provided.iter().zip(expected.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("static header is valid ASCII")
}

fn respond_with(request: Request, body: &str, content_type: &str) {
    let mut response = Response::from_data(body.as_bytes().to_vec());
    response.add_header(header("Content-Type", content_type));
    response.add_header(header("Content-Security-Policy", CSP));
    response.add_header(header("X-Content-Type-Options", "nosniff"));
    response.add_header(header("Referrer-Policy", "no-referrer"));
    response.add_header(header("Cache-Control", "no-store"));
    let _ = request.respond(response);
}
