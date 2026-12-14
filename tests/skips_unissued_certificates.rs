#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    const HOSTNAME: &str = "example.org";
    const UNREACHABLE_UPSTREAM: &str = "127.0.0.1:9";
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

    const ISSUED_CERTIFICATE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/example.org.cert.pem"
    );
    const ISSUED_KEY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/example.org.key.pem"
    );
    const NOT_ISSUED_CERTIFICATE: &str = "/nonexistent/send.example.org/fullchain.pem";
    const NOT_ISSUED_KEY: &str = "/nonexistent/send.example.org/key.pem";

    fn proxy_command(https_port: u16, certificates: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_host-proxy"));
        command
            .env(
                "HOST_PROXY_ROUTES",
                format!("{HOSTNAME}={UNREACHABLE_UPSTREAM},send.{HOSTNAME}={UNREACHABLE_UPSTREAM}"),
            )
            .env("HOST_PROXY_CERTIFICATES", certificates)
            .env(
                "HOST_PROXY_HTTPS_ADDRESSES",
                format!("127.0.0.1:{https_port}"),
            )
            .env(
                "HOST_PROXY_HTTP_ADDRESSES",
                format!("127.0.0.1:{}", unused_local_port()),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        command
    }

    fn issued_and_not_issued() -> String {
        format!("{ISSUED_CERTIFICATE}:{ISSUED_KEY},{NOT_ISSUED_CERTIFICATE}:{NOT_ISSUED_KEY}")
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

    fn status_line_for(path: &str, https_port: u16, proxy: &mut RunningProxy) -> String {
        let stream = connect_when_listening(https_port, proxy);
        let mut connector_builder =
            SslConnector::builder(SslMethod::tls()).expect("failed to build a TLS connector");
        connector_builder.set_verify(SslVerifyMode::NONE);
        let mut tls_stream = connector_builder
            .build()
            .connect(HOSTNAME, stream)
            .expect("the TLS handshake failed");
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: {HOSTNAME}\r\nConnection: close\r\n\r\n");
        tls_stream
            .write_all(request.as_bytes())
            .expect("failed to send the request");
        let mut response = String::new();
        if let Err(error) = tls_stream.read_to_string(&mut response) {
            eprintln!("the response ended uncleanly: {error}");
        }
        response.lines().next().unwrap_or_default().to_string()
    }

    #[test]
    fn a_certificate_not_issued_yet_is_skipped_and_the_rest_are_served() {
        let https_port = unused_local_port();
        let process = proxy_command(https_port, &issued_and_not_issued())
            .spawn()
            .expect("failed to start host-proxy");
        let mut proxy = RunningProxy { process };

        let status_line = status_line_for("/", https_port, &mut proxy);

        assert!(
            status_line.starts_with("HTTP/1.1 502"),
            "the issued hostname should be routed, got {status_line:?}"
        );
    }

    #[test]
    fn a_reload_check_passes_while_a_certificate_is_not_issued_yet() {
        let status = proxy_command(unused_local_port(), &issued_and_not_issued())
            .arg("--test")
            .status()
            .expect("failed to run host-proxy");

        assert!(status.success());
    }

    #[test]
    fn the_proxy_refuses_to_start_without_any_issued_certificate() {
        let status = proxy_command(
            unused_local_port(),
            &format!("{NOT_ISSUED_CERTIFICATE}:{NOT_ISSUED_KEY}"),
        )
        .arg("--test")
        .status()
        .expect("failed to run host-proxy");

        assert!(!status.success());
    }

    #[test]
    fn a_certificate_missing_only_its_key_still_fails() {
        let status = proxy_command(
            unused_local_port(),
            &format!("{ISSUED_CERTIFICATE}:{ISSUED_KEY},{ISSUED_CERTIFICATE}:{NOT_ISSUED_KEY}"),
        )
        .arg("--test")
        .status()
        .expect("failed to run host-proxy");

        assert!(!status.success());
    }
}
