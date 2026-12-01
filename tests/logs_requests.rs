#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use serde_json::Value;

    const FIXTURES_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    const HOSTNAME: &str = "example.org";
    const UNROUTED_HOSTNAME: &str = "unknown.example";
    const FAILING_PATH: &str = "/fail";
    const SUCCEEDING_PATH: &str = "/ok";
    const COMPLETED_EVENT: &str = "proxy.request.completed";
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
    const RETRY_INTERVAL: Duration = Duration::from_millis(50);

    fn unused_local_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .expect("no free local port")
    }

    fn start_upstream() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind the upstream");
        let port = listener
            .local_addr()
            .expect("the upstream has no address")
            .port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                answer_by_path(stream);
            }
        });
        port
    }

    fn answer_by_path(stream: TcpStream) {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).is_err() {
            return;
        }
        let mut header_line = String::new();
        while reader
            .read_line(&mut header_line)
            .is_ok_and(|length| length > 0)
            && header_line != "\r\n"
        {
            header_line.clear();
        }
        let status = if request_line.contains(FAILING_PATH) {
            "503 Service Unavailable"
        } else {
            "204 No Content"
        };
        let response =
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        if let Err(error) = reader.get_mut().write_all(response.as_bytes()) {
            eprintln!("the upstream failed to answer: {error}");
        }
    }

    fn start_proxy(https_port: u16, upstream_port: u16) -> Child {
        Command::new(env!("CARGO_BIN_EXE_host-proxy"))
            .env(
                "HOST_PROXY_ROUTES",
                format!("{HOSTNAME}=127.0.0.1:{upstream_port}!failures-only"),
            )
            .env(
                "HOST_PROXY_CERTIFICATES",
                format!(
                    "{FIXTURES_DIRECTORY}/example.org.cert.pem:{FIXTURES_DIRECTORY}/example.org.key.pem"
                ),
            )
            .env("HOST_PROXY_HTTPS_ADDRESSES", format!("127.0.0.1:{https_port}"))
            .env("HOST_PROXY_HTTP_ADDRESSES", format!("127.0.0.1:{}", unused_local_port()))
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start host-proxy")
    }

    fn connect_when_listening(port: u16, proxy: &mut Child) -> TcpStream {
        let started_at = Instant::now();
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                return stream;
            }
            if let Some(status) = proxy.try_wait().expect("failed to poll host-proxy") {
                panic!("host-proxy exited before listening: {status}");
            }
            assert!(
                started_at.elapsed() < STARTUP_TIMEOUT,
                "host-proxy never listened on port {port}"
            );
            thread::sleep(RETRY_INTERVAL);
        }
    }

    fn get(https_port: u16, proxy: &mut Child, host: &str, path: &str) -> String {
        let stream = connect_when_listening(https_port, proxy);
        let mut connector_builder =
            SslConnector::builder(SslMethod::tls()).expect("failed to build a TLS connector");
        connector_builder.set_verify(SslVerifyMode::NONE);
        let mut tls_stream = connector_builder
            .build()
            .connect(HOSTNAME, stream)
            .expect("the TLS handshake failed");
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls_stream
            .write_all(request.as_bytes())
            .expect("failed to send the request");
        let mut response = String::new();
        if let Err(error) = tls_stream.read_to_string(&mut response) {
            eprintln!("the response ended uncleanly: {error}");
        }
        response
    }

    fn stop_and_read_log_lines(mut proxy: Child) -> Vec<Value> {
        proxy.kill().expect("failed to stop the proxy");
        let output = proxy
            .wait_with_output()
            .expect("failed to collect the proxy's output");
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn completed_requests(log_lines: &[Value]) -> Vec<&Value> {
        log_lines
            .iter()
            .filter(|line| line["event"] == COMPLETED_EVENT)
            .collect()
    }

    #[test]
    fn each_request_is_one_structured_line_and_quiet_routes_log_only_failures() {
        let upstream_port = start_upstream();
        let https_port = unused_local_port();
        let mut proxy = start_proxy(https_port, upstream_port);

        let unrouted = get(https_port, &mut proxy, UNROUTED_HOSTNAME, "/.env");
        assert!(unrouted.starts_with("HTTP/1.1 404"), "got {unrouted:?}");
        let succeeded = get(https_port, &mut proxy, HOSTNAME, SUCCEEDING_PATH);
        assert!(succeeded.starts_with("HTTP/1.1 204"), "got {succeeded:?}");
        let failed = get(https_port, &mut proxy, HOSTNAME, FAILING_PATH);
        assert!(failed.starts_with("HTTP/1.1 503"), "got {failed:?}");

        let log_lines = stop_and_read_log_lines(proxy);
        let requests = completed_requests(&log_lines);
        assert_eq!(requests.len(), 2, "logged {requests:#?}");

        let unrouted_line = requests
            .iter()
            .find(|line| line["server.address"] == UNROUTED_HOSTNAME)
            .expect("the unrouted request was not logged");
        assert_eq!(unrouted_line["proxy.outcome"], "unrouted");
        assert_eq!(unrouted_line["http.response.status_code"], 404);
        assert!(unrouted_line["duration_milliseconds"].is_u64());
        assert!(unrouted_line["http.response.body.size"].is_u64());

        let failed_line = requests
            .iter()
            .find(|line| line["url.path"] == FAILING_PATH)
            .expect("the failed request on the quiet route was not logged");
        assert_eq!(failed_line["proxy.outcome"], "proxied");
        assert_eq!(failed_line["http.response.status_code"], 503);

        assert!(
            !requests
                .iter()
                .any(|line| line["url.path"] == SUCCEEDING_PATH),
            "the quiet route logged a success"
        );
        assert!(
            log_lines
                .iter()
                .all(|line| line["event"] != "proxy.route.unmatched"),
            "the unrouted request was logged twice"
        );
    }
}
