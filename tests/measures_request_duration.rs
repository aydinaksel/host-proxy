#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};

    const FIXTURES_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    const HOSTNAME: &str = "example.org";
    const UNROUTED_HOSTNAME: &str = "unknown.example";
    const UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
    const RETRY_INTERVAL: Duration = Duration::from_millis(50);
    const ROUTED_DURATION_COUNT: &str =
        "host_proxy_http_request_duration_seconds_count{hostname=\"example.org\"} 1";
    const UNROUTED_DURATION_COUNT: &str =
        "host_proxy_http_request_duration_seconds_count{hostname=\"unrouted\"} 1";
    const UPGRADED_REQUEST_COUNT: &str =
        "host_proxy_http_requests_total{hostname=\"example.org\",status=\"101\"} 1";

    struct RunningProxy {
        process: Child,
    }

    impl Drop for RunningProxy {
        fn drop(&mut self) {
            if let Err(error) = self.process.kill() {
                eprintln!("failed to stop the proxy: {error}");
            }
            if let Err(error) = self.process.wait() {
                eprintln!("failed to reap the proxy: {error}");
            }
        }
    }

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
                answer(stream);
            }
        });
        port
    }

    fn answer(stream: TcpStream) {
        let mut reader = BufReader::new(stream);
        let mut asks_for_upgrade = false;
        let mut header_line = String::new();
        while reader
            .read_line(&mut header_line)
            .is_ok_and(|length| length > 0)
            && header_line != "\r\n"
        {
            asks_for_upgrade |= header_line.to_ascii_lowercase().starts_with("upgrade:");
            header_line.clear();
        }
        let response = if asks_for_upgrade {
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {UPGRADE_PROTOCOL}\r\nConnection: upgrade\r\n\r\n"
            )
        } else {
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        };
        if let Err(error) = reader.get_mut().write_all(response.as_bytes()) {
            eprintln!("the upstream failed to answer: {error}");
        }
    }

    fn start_proxy(https_port: u16, metrics_port: u16, upstream_port: u16) -> RunningProxy {
        let process = Command::new(env!("CARGO_BIN_EXE_host-proxy"))
            .env(
                "HOST_PROXY_ROUTES",
                format!("{HOSTNAME}=127.0.0.1:{upstream_port}!upgrades"),
            )
            .env(
                "HOST_PROXY_CERTIFICATES",
                format!(
                    "{FIXTURES_DIRECTORY}/example.org.cert.pem:{FIXTURES_DIRECTORY}/example.org.key.pem"
                ),
            )
            .env("HOST_PROXY_HTTPS_ADDRESSES", format!("127.0.0.1:{https_port}"))
            .env("HOST_PROXY_HTTP_ADDRESSES", format!("127.0.0.1:{}", unused_local_port()))
            .env("HOST_PROXY_METRICS_ADDRESS", format!("127.0.0.1:{metrics_port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to start host-proxy");
        RunningProxy { process }
    }

    fn connect_when_listening(port: u16, proxy: &mut RunningProxy) -> TcpStream {
        let started_at = Instant::now();
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                return stream;
            }
            if let Some(status) = proxy.process.try_wait().expect("failed to poll host-proxy") {
                panic!("host-proxy exited before listening: {status}");
            }
            assert!(
                started_at.elapsed() < STARTUP_TIMEOUT,
                "host-proxy never listened on port {port}"
            );
            thread::sleep(RETRY_INTERVAL);
        }
    }

    fn connect_over_tls(https_port: u16, proxy: &mut RunningProxy) -> SslStream<TcpStream> {
        let stream = connect_when_listening(https_port, proxy);
        let mut connector_builder =
            SslConnector::builder(SslMethod::tls()).expect("failed to build a TLS connector");
        connector_builder.set_verify(SslVerifyMode::NONE);
        connector_builder
            .build()
            .connect(HOSTNAME, stream)
            .expect("the TLS handshake failed")
    }

    fn send(https_port: u16, proxy: &mut RunningProxy, request: &str) -> String {
        let mut tls_stream = connect_over_tls(https_port, proxy);
        tls_stream
            .write_all(request.as_bytes())
            .expect("failed to send the request");
        let mut response = String::new();
        if let Err(error) = tls_stream.read_to_string(&mut response) {
            eprintln!("the response ended uncleanly: {error}");
        }
        response
    }

    fn scrape(metrics_port: u16, proxy: &mut RunningProxy) -> String {
        let mut stream = connect_when_listening(metrics_port, proxy);
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("failed to ask for the metrics");
        let mut response = String::new();
        if let Err(error) = stream.read_to_string(&mut response) {
            eprintln!("the metrics response ended uncleanly: {error}");
        }
        response
    }

    fn scrape_once_it_contains(
        metrics_port: u16,
        proxy: &mut RunningProxy,
        expected_line: &str,
    ) -> String {
        let started_at = Instant::now();
        loop {
            let metrics = scrape(metrics_port, proxy);
            if metrics.lines().any(|line| line == expected_line) {
                return metrics;
            }
            assert!(
                started_at.elapsed() < STARTUP_TIMEOUT,
                "the metrics never showed {expected_line:?}:\n{metrics}"
            );
            thread::sleep(RETRY_INTERVAL);
        }
    }

    #[test]
    fn answered_requests_are_timed_and_upgraded_connections_are_not() {
        let upstream_port = start_upstream();
        let https_port = unused_local_port();
        let metrics_port = unused_local_port();
        let mut proxy = start_proxy(https_port, metrics_port, upstream_port);

        let proxied = send(
            https_port,
            &mut proxy,
            &format!("GET / HTTP/1.1\r\nHost: {HOSTNAME}\r\nConnection: close\r\n\r\n"),
        );
        assert!(proxied.starts_with("HTTP/1.1 204"), "got {proxied:?}");

        let unrouted = send(
            https_port,
            &mut proxy,
            &format!("GET / HTTP/1.1\r\nHost: {UNROUTED_HOSTNAME}\r\nConnection: close\r\n\r\n"),
        );
        assert!(unrouted.starts_with("HTTP/1.1 404"), "got {unrouted:?}");

        let upgraded = send(
            https_port,
            &mut proxy,
            &format!(
                "GET / HTTP/1.1\r\nHost: {HOSTNAME}\r\nUpgrade: {UPGRADE_PROTOCOL}\r\nConnection: upgrade\r\n\r\n"
            ),
        );
        assert!(upgraded.starts_with("HTTP/1.1 101"), "got {upgraded:?}");

        let metrics = scrape_once_it_contains(metrics_port, &mut proxy, UPGRADED_REQUEST_COUNT);
        assert!(
            metrics.lines().any(|line| line == ROUTED_DURATION_COUNT),
            "the routed request was not timed exactly once:\n{metrics}"
        );
        assert!(
            metrics.lines().any(|line| line == UNROUTED_DURATION_COUNT),
            "the unrouted request was not timed:\n{metrics}"
        );
    }
}
