#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    const FIXTURES_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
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

    fn proxy_command(https_port: u16, traps: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_host-proxy"));
        command
            .env("HOST_PROXY_ROUTES", format!("{HOSTNAME}={UNREACHABLE_UPSTREAM}"))
            .env("HOST_PROXY_SCANNER_TRAPS", traps)
            .env("HOST_PROXY_SCANNER_BAN_AFTER_PROBES", "1")
            .env(
                "HOST_PROXY_CERTIFICATES",
                format!(
                    "{FIXTURES_DIRECTORY}/example.org.cert.pem:{FIXTURES_DIRECTORY}/example.org.key.pem"
                ),
            )
            .env("HOST_PROXY_HTTPS_ADDRESSES", format!("127.0.0.1:{https_port}"))
            .env(
                "HOST_PROXY_HTTP_ADDRESSES",
                format!("127.0.0.1:{}", unused_local_port()),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        command
    }

    fn start_proxy(https_port: u16) -> RunningProxy {
        let process = proxy_command(https_port, "wp-admin+*.php")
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
    fn a_loopback_client_is_never_trapped_or_banned() {
        let https_port = unused_local_port();
        let mut proxy = start_proxy(https_port);

        for path in [
            "/wp-admin",
            "/index.php",
            "/wp-admin",
            "/download/0123456789abcdef",
        ] {
            let status_line = status_line_for(path, https_port, &mut proxy);
            assert!(
                status_line.starts_with("HTTP/1.1 502"),
                "{path} should reach the unreachable upstream, got {status_line:?}"
            );
        }
    }

    #[test]
    fn a_malformed_trap_stops_the_proxy_from_starting() {
        let status = proxy_command(unused_local_port(), "wp-admin/install.php")
            .status()
            .expect("failed to run host-proxy");

        assert!(!status.success());
    }
}
