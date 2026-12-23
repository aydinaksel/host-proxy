#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    const FIXTURES_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    const CERTIFICATE_HOSTNAME: &str = "example.org";
    const DEFAULT_HOSTNAME: &str = "example.org";
    const QUIET_HOSTNAME: &str = "quiet.example.org";
    const CUSTOM_HOSTNAME: &str = "custom.example.org";
    const CUSTOM_VALUE: &str = "max-age=60";
    const UPSTREAM_OWN_PATH: &str = "/own";
    const UPSTREAM_OWN_VALUE: &str = "max-age=63072000; includeSubDomains; preload";
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
    const RETRY_INTERVAL: Duration = Duration::from_millis(50);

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
        let own_header = if request_line.contains(UPSTREAM_OWN_PATH) {
            format!("Strict-Transport-Security: {UPSTREAM_OWN_VALUE}\r\n")
        } else {
            String::new()
        };
        let response = format!(
            "HTTP/1.1 204 No Content\r\n{own_header}Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        if let Err(error) = reader.get_mut().write_all(response.as_bytes()) {
            eprintln!("the upstream failed to answer: {error}");
        }
    }

    fn start_proxy(https_port: u16, upstream_port: u16) -> RunningProxy {
        let upstream = format!("127.0.0.1:{upstream_port}");
        let routes = format!(
            "{DEFAULT_HOSTNAME}={upstream},{QUIET_HOSTNAME}={upstream}!no-hsts,{CUSTOM_HOSTNAME}={upstream}!hsts={CUSTOM_VALUE}"
        );
        let process = Command::new(env!("CARGO_BIN_EXE_host-proxy"))
            .env("HOST_PROXY_ROUTES", routes)
            .env(
                "HOST_PROXY_CERTIFICATES",
                format!(
                    "{FIXTURES_DIRECTORY}/example.org.cert.pem:{FIXTURES_DIRECTORY}/example.org.key.pem"
                ),
            )
            .env("HOST_PROXY_HTTPS_ADDRESSES", format!("127.0.0.1:{https_port}"))
            .env("HOST_PROXY_HTTP_ADDRESSES", format!("127.0.0.1:{}", unused_local_port()))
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

    fn strict_transport_security(
        https_port: u16,
        proxy: &mut RunningProxy,
        host: &str,
        path: &str,
    ) -> Vec<String> {
        let stream = connect_when_listening(https_port, proxy);
        let mut connector_builder =
            SslConnector::builder(SslMethod::tls()).expect("failed to build a TLS connector");
        connector_builder.set_verify(SslVerifyMode::NONE);
        let mut tls_stream = connector_builder
            .build()
            .connect(CERTIFICATE_HOSTNAME, stream)
            .expect("the TLS handshake failed");
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls_stream
            .write_all(request.as_bytes())
            .expect("failed to send the request");
        let mut response = String::new();
        if let Err(error) = tls_stream.read_to_string(&mut response) {
            eprintln!("the response ended uncleanly: {error}");
        }
        assert!(response.starts_with("HTTP/1.1 204"), "got {response:?}");
        response
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| {
                name.trim()
                    .eq_ignore_ascii_case("strict-transport-security")
            })
            .map(|(_, value)| value.trim().to_owned())
            .collect()
    }

    #[test]
    fn every_route_sends_a_year_of_hsts_unless_told_otherwise() {
        let upstream_port = start_upstream();
        let https_port = unused_local_port();
        let mut proxy = start_proxy(https_port, upstream_port);

        assert_eq!(
            strict_transport_security(https_port, &mut proxy, DEFAULT_HOSTNAME, "/"),
            ["max-age=31536000"]
        );
        assert_eq!(
            strict_transport_security(https_port, &mut proxy, DEFAULT_HOSTNAME, UPSTREAM_OWN_PATH),
            [UPSTREAM_OWN_VALUE]
        );
        assert_eq!(
            strict_transport_security(https_port, &mut proxy, QUIET_HOSTNAME, "/"),
            Vec::<String>::new()
        );
        assert_eq!(
            strict_transport_security(https_port, &mut proxy, CUSTOM_HOSTNAME, "/"),
            [CUSTOM_VALUE]
        );
    }
}
