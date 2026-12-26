use i_leaked_it_lib::checks::public_ip::{public_ip_check_with, PublicIpOutcome};
use i_leaked_it_lib::report::{Finding, NotCheckedItem, Risk, Viewer};
use i_leaked_it_lib::settings::ScanSettings;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tiny_http::{Header, Response, Server};

// A local HTTP stub. No test touches the internet.
struct Stub {
    port: u16,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    server: Arc<Server>,
    thread: Option<JoinHandle<()>>,
}

impl Stub {
    fn start(status: u16, body: &str, delay: Duration) -> Self {
        let server = Arc::new(Server::http("127.0.0.1:0").expect("stub binds"));
        let port = server
            .server_addr()
            .to_ip()
            .expect("stub has an IP address")
            .port();
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_server = Arc::clone(&server);
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let body = body.to_string();
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match thread_server.recv_timeout(Duration::from_millis(20)) {
                    Ok(Some(request)) => {
                        thread_requests.fetch_add(1, Ordering::SeqCst);
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        let header = Header::from_bytes(
                            "Content-Type".as_bytes(),
                            "application/json".as_bytes(),
                        )
                        .expect("valid header");
                        let response = Response::from_string(body.clone())
                            .with_header(header)
                            .with_status_code(status);
                        let _ = request.respond(response);
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });
        Stub {
            port,
            requests,
            stop,
            server,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.server.unblock();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn settings_for(url: &str) -> ScanSettings {
    ScanSettings {
        ip_echo_url: url.to_string(),
        ..ScanSettings::default()
    }
}

fn expect_finding(outcome: PublicIpOutcome) -> Finding {
    match outcome {
        PublicIpOutcome::Finding { finding, .. } => finding,
        other => panic!("expected a finding, got {other:?}"),
    }
}

fn expect_not_checked(outcome: PublicIpOutcome) -> NotCheckedItem {
    match outcome {
        PublicIpOutcome::NotChecked(item) => item,
        other => panic!("expected a not-checked item, got {other:?}"),
    }
}

#[test]
fn public_ip_json_answer_returns_info_finding() {
    let stub = Stub::start(200, r#"{"ip":"203.0.113.42"}"#, Duration::ZERO);
    let settings = settings_for(&stub.url());
    let finding = expect_finding(public_ip_check_with(&settings, Duration::from_secs(2)));

    assert_eq!(finding.id, "web.public-ip");
    assert_eq!(finding.viewer, Viewer::Website);
    assert_eq!(finding.risk, Risk::Info);
    assert_eq!(finding.title, "Public IP address");
    assert_eq!(finding.observed, "203.0.113.42 (IPv4)");
    assert!(finding.meaning.contains("approximate location"));
    assert!(finding.fix.is_some());
    assert_eq!(stub.requests.load(Ordering::SeqCst), 1);
}

#[test]
fn public_ip_plain_text_answer_returns_info_finding() {
    let stub = Stub::start(200, "2001:db8::1\n", Duration::ZERO);
    let settings = settings_for(&stub.url());
    let finding = expect_finding(public_ip_check_with(&settings, Duration::from_secs(2)));
    assert_eq!(finding.observed, "2001:db8::1 (IPv6)");
    assert_eq!(finding.risk, Risk::Info);
    assert_eq!(stub.requests.load(Ordering::SeqCst), 1);
}

#[test]
fn public_ip_bad_answers_become_not_checked() {
    for body in [
        r#"{"ip":"not-an-ip"}"#,
        r#"{"address":"203.0.113.42"}"#,
        "not an ip",
        "{broken json",
        "",
    ] {
        let stub = Stub::start(200, body, Duration::ZERO);
        let settings = settings_for(&stub.url());
        let item = expect_not_checked(public_ip_check_with(&settings, Duration::from_secs(2)));
        assert_eq!(item.id, "web.public-ip");
        assert_eq!(item.viewer, Viewer::Website);
        assert_eq!(item.title, "Public IP address");
        assert!(!item.reason.trim().is_empty(), "body {body:?}");
    }
}

#[test]
fn public_ip_http_error_and_redirect_become_not_checked_with_status() {
    for status in [301u16, 403, 500, 503] {
        let stub = Stub::start(status, "nope", Duration::ZERO);
        let settings = settings_for(&stub.url());
        let item = expect_not_checked(public_ip_check_with(&settings, Duration::from_secs(2)));
        assert!(
            item.reason.contains(&status.to_string()),
            "status {status}: {}",
            item.reason
        );
        // Redirects are not followed and errors are not retried.
        assert_eq!(stub.requests.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn public_ip_slow_endpoint_times_out_with_plain_reason() {
    let stub = Stub::start(200, r#"{"ip":"203.0.113.42"}"#, Duration::from_millis(900));
    let settings = settings_for(&stub.url());
    let started = Instant::now();
    let item = expect_not_checked(public_ip_check_with(&settings, Duration::from_millis(150)));
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(800), "took {elapsed:?}");
    assert_eq!(item.reason, "The IP echo endpoint did not answer in time.");
    drop(stub);
}

#[test]
fn public_ip_offline_makes_no_request() {
    let stub = Stub::start(200, r#"{"ip":"203.0.113.42"}"#, Duration::ZERO);
    let mut settings = settings_for(&stub.url());
    settings.offline_mode = true;
    let item = expect_not_checked(public_ip_check_with(&settings, Duration::from_secs(2)));
    assert_eq!(item.reason, "Offline mode is on.");
    assert_eq!(item.id, "web.public-ip");
    assert_eq!(stub.requests.load(Ordering::SeqCst), 0);
}

#[test]
fn public_ip_unreachable_endpoint_becomes_not_checked() {
    // Bind and drop a listener to get a loopback port with nothing on it.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);

    let settings = settings_for(&format!("http://127.0.0.1:{port}/"));
    let item = expect_not_checked(public_ip_check_with(&settings, Duration::from_secs(2)));
    assert_eq!(item.id, "web.public-ip");
    assert!(!item.reason.trim().is_empty());
    assert_ne!(item.reason, "Offline mode is on.");
}
