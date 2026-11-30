#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::{Duration, Instant};

    use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};

    const FIXTURES_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    const HOSTNAME: &str = "example.org";
    const CONTROL_PROTOCOL: &str = "tailscale-control-protocol";
    const CLIENT_MESSAGE: &[u8] = b"ping";
    const UPSTREAM_MESSAGE: &[u8] = b"pong";
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
    const RETRY_INTERVAL: Duration = Duration::from_millis(50);
    const HEAD_END: &[u8] = b"\r\n\r\n";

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

    fn read_head(stream: &mut impl Read) -> String {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(HEAD_END) {
            match stream.read(&mut byte) {
                Ok(1) => head.extend_from_slice(&byte),
                Ok(_) => break,
                Err(error) => {
                    eprintln!("reading a message head failed: {error}");
                    break;
                }
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn requests_control_protocol(head: &str) -> bool {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .any(|(name, value)| {
                name.trim().eq_ignore_ascii_case("upgrade")
                    && value.trim().eq_ignore_ascii_case(CONTROL_PROTOCOL)
            })
    }

    fn start_control_server() -> (u16, Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind the upstream");
        let port = listener
            .local_addr()
            .expect("the upstream has no address")
            .port();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let request_head = answer_like_a_control_server(stream);
                if sender.send(request_head).is_err() {
                    return;
                }
            }
        });
        (port, receiver)
    }

    fn answer_like_a_control_server(mut stream: TcpStream) -> String {
        let request_head = read_head(&mut stream);
        if !requests_control_protocol(&request_head) {
            let refusal =
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            if let Err(error) = stream.write_all(refusal.as_bytes()) {
                eprintln!("the upstream failed to refuse: {error}");
            }
            return request_head;
        }
        let switching = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {CONTROL_PROTOCOL}\r\nConnection: Upgrade\r\n\r\n"
        );
        let mut client_message = [0_u8; CLIENT_MESSAGE.len()];
        let exchanged = stream
            .write_all(switching.as_bytes())
            .and_then(|()| stream.read_exact(&mut client_message))
            .and_then(|()| {
                if client_message == CLIENT_MESSAGE {
                    stream.write_all(UPSTREAM_MESSAGE)
                } else {
                    Ok(())
                }
            });
        if let Err(error) = exchanged {
            eprintln!("the upstream failed to exchange over the upgrade: {error}");
        }
        request_head
    }

    fn start_proxy(https_port: u16, upstream_port: u16, route_tags: &str) -> RunningProxy {
        let process = Command::new(env!("CARGO_BIN_EXE_host-proxy"))
            .env(
                "HOST_PROXY_ROUTES",
                format!("{HOSTNAME}=127.0.0.1:{upstream_port}{route_tags}"),
            )
            .env(
                "HOST_PROXY_CERTIFICATES",
                format!(
                    "{FIXTURES_DIRECTORY}/example.org.cert.pem:{FIXTURES_DIRECTORY}/example.org.key.pem"
                ),
            )
            .env("HOST_PROXY_HTTPS_ADDRESSES", format!("127.0.0.1:{https_port}"))
            .env("HOST_PROXY_HTTP_ADDRESSES", format!("127.0.0.1:{}", unused_local_port()))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to start host-proxy");
        RunningProxy { process }
    }

    fn connect_over_tls(port: u16, proxy: &mut RunningProxy) -> SslStream<TcpStream> {
        let started_at = Instant::now();
        let stream = loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                break stream;
            }
            if let Some(status) = proxy.process.try_wait().expect("failed to poll host-proxy") {
                panic!("host-proxy exited before listening: {status}");
            }
            assert!(
                started_at.elapsed() < STARTUP_TIMEOUT,
                "host-proxy never listened on port {port}"
            );
            thread::sleep(RETRY_INTERVAL);
        };
        let mut connector_builder =
            SslConnector::builder(SslMethod::tls()).expect("failed to build a TLS connector");
        connector_builder.set_verify(SslVerifyMode::NONE);
        connector_builder
            .build()
            .connect(HOSTNAME, stream)
            .expect("the TLS handshake failed")
    }

    fn send_control_upgrade(tls_stream: &mut SslStream<TcpStream>) -> String {
        let request = format!(
            "POST /ts2021 HTTP/1.1\r\nHost: {HOSTNAME}\r\nUpgrade: {CONTROL_PROTOCOL}\r\n\
             Connection: upgrade\r\nX-Tailscale-Handshake: AAAA\r\n\r\n"
        );
        tls_stream
            .write_all(request.as_bytes())
            .expect("failed to send the upgrade request");
        read_head(tls_stream)
    }

    #[test]
    fn a_route_that_forwards_upgrades_carries_a_non_websocket_protocol_both_ways() {
        let (upstream_port, upstream_requests) = start_control_server();
        let https_port = unused_local_port();
        let mut proxy = start_proxy(https_port, upstream_port, "!upgrades");

        let mut tls_stream = connect_over_tls(https_port, &mut proxy);
        let response_head = send_control_upgrade(&mut tls_stream);
        assert!(
            response_head.starts_with("HTTP/1.1 101"),
            "got {response_head:?}"
        );

        tls_stream
            .write_all(CLIENT_MESSAGE)
            .expect("failed to write over the upgraded connection");
        let mut upstream_message = [0_u8; UPSTREAM_MESSAGE.len()];
        tls_stream
            .read_exact(&mut upstream_message)
            .expect("nothing came back over the upgraded connection");
        assert_eq!(upstream_message, UPSTREAM_MESSAGE);

        let upstream_request = upstream_requests
            .recv_timeout(STARTUP_TIMEOUT)
            .expect("the upgrade never reached the upstream");
        assert!(requests_control_protocol(&upstream_request));
    }

    #[test]
    fn a_route_without_it_strips_a_non_websocket_upgrade() {
        let (upstream_port, upstream_requests) = start_control_server();
        let https_port = unused_local_port();
        let mut proxy = start_proxy(https_port, upstream_port, "");

        let mut tls_stream = connect_over_tls(https_port, &mut proxy);
        let response_head = send_control_upgrade(&mut tls_stream);
        assert!(
            response_head.starts_with("HTTP/1.1 500"),
            "got {response_head:?}"
        );

        let upstream_request = upstream_requests
            .recv_timeout(STARTUP_TIMEOUT)
            .expect("the request never reached the upstream");
        assert!(!requests_control_protocol(&upstream_request));
    }
}
