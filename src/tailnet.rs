use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora_memory_cache::{Lookup, RTCache};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{event, Level};

pub const DEFAULT_TAILSCALED_SOCKET_PATH: &str = "/run/tailscale/tailscaled.sock";
pub(crate) const USER_LOGIN_HEADER: &str = "x-tailnet-user-login";
pub(crate) const USER_NAME_HEADER: &str = "x-tailnet-user-name";

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(500);
const CACHE_LIFETIME: Duration = Duration::from_mins(1);
const CACHED_IDENTITIES: usize = 1024;
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const WHOIS_HTTP_VERSION_WITHOUT_CHUNKED_BODIES: &str = "HTTP/1.0";
const LOCAL_API_HOST: &str = "local-tailscaled.sock";
const SUCCESS_STATUS_CODE: &str = "200";
const TAILSCALE_IPV6_PREFIX: [u16; 3] = [0xfd7a, 0x115c, 0xa1e0];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TailnetIdentity {
    pub(crate) login_name: String,
    pub(crate) display_name: String,
}

#[derive(Deserialize)]
struct WhoisResponse {
    #[serde(rename = "UserProfile")]
    user_profile: UserProfile,
}

#[derive(Deserialize)]
struct UserProfile {
    #[serde(rename = "LoginName")]
    login_name: String,
    #[serde(rename = "DisplayName", default)]
    display_name: String,
}

pub(crate) struct TailnetWhois {
    socket_path: Arc<str>,
    identities_by_address: RTCache<IpAddr, TailnetIdentity, WhoisLookup, WhoisRequest>,
}

struct WhoisRequest {
    socket_path: Arc<str>,
    client: SocketAddr,
}

struct WhoisLookup;

#[derive(Debug)]
struct WhoisFailure(String);

impl fmt::Display for WhoisFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for WhoisFailure {}

#[async_trait]
impl Lookup<IpAddr, TailnetIdentity, WhoisRequest> for WhoisLookup {
    async fn lookup(
        _address: &IpAddr,
        request: Option<&WhoisRequest>,
    ) -> Result<(TailnetIdentity, Option<Duration>), Box<dyn std::error::Error + Send + Sync>> {
        let request =
            request.ok_or_else(|| WhoisFailure("no client was given to look up".to_string()))?;
        let client = request.client;
        match tokio::time::timeout(LOOKUP_TIMEOUT, look_up(&request.socket_path, client)).await {
            Ok(Ok(identity)) => Ok((identity, Some(CACHE_LIFETIME))),
            Ok(Err(error)) => {
                event!(
                    name: "proxy.tailnet.lookup_failed",
                    Level::WARN,
                    client.address = client.to_string(),
                    error.message = error,
                    "could not identify tailnet client {{client.address}}: {{error.message}}",
                );
                Err(Box::new(WhoisFailure(error)))
            }
            Err(elapsed) => {
                event!(
                    name: "proxy.tailnet.lookup_timed_out",
                    Level::WARN,
                    client.address = client.to_string(),
                    error.message = elapsed.to_string(),
                    "tailscaled did not identify {{client.address}} in time: {{error.message}}",
                );
                Err(Box::new(WhoisFailure(elapsed.to_string())))
            }
        }
    }
}

fn is_tailnet_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => {
            let [first_octet, second_octet, _, _] = ipv4.octets();
            first_octet == 100 && (second_octet & 0xC0) == 64
        }
        IpAddr::V6(ipv6) => match ipv6.to_ipv4_mapped() {
            Some(mapped_ipv4) => is_tailnet_address(IpAddr::V4(mapped_ipv4)),
            None => ipv6.segments().starts_with(&TAILSCALE_IPV6_PREFIX),
        },
    }
}

fn parse_whois_response(response: &[u8]) -> Result<TailnetIdentity, String> {
    let text = std::str::from_utf8(response)
        .map_err(|error| format!("tailscaled answered with invalid UTF-8: {error}"))?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "tailscaled answered without a header terminator".to_string())?;
    let status_code = head
        .lines()
        .next()
        .and_then(|status_line| status_line.split_whitespace().nth(1))
        .ok_or_else(|| "tailscaled answered without a status line".to_string())?;
    if status_code != SUCCESS_STATUS_CODE {
        return Err(format!(
            "tailscaled answered {status_code}: {}",
            body.trim()
        ));
    }
    let whois: WhoisResponse = serde_json::from_str(body)
        .map_err(|error| format!("tailscaled answered with unexpected JSON: {error}"))?;
    Ok(TailnetIdentity {
        login_name: whois.user_profile.login_name,
        display_name: whois.user_profile.display_name,
    })
}

impl TailnetWhois {
    pub(crate) fn new(socket_path: String) -> Self {
        TailnetWhois {
            socket_path: Arc::from(socket_path),
            identities_by_address: RTCache::new(
                CACHED_IDENTITIES,
                Some(LOOKUP_TIMEOUT),
                Some(LOOKUP_TIMEOUT),
            ),
        }
    }

    pub(crate) async fn identify(&self, client: SocketAddr) -> Option<TailnetIdentity> {
        if !is_tailnet_address(client.ip()) {
            return None;
        }
        let request = WhoisRequest {
            socket_path: Arc::clone(&self.socket_path),
            client,
        };
        let (identity, _cache_status) = self
            .identities_by_address
            .get(&client.ip(), Some(CACHE_LIFETIME), Some(&request))
            .await;
        identity.ok()
    }
}

async fn look_up(socket_path: &str, client: SocketAddr) -> Result<TailnetIdentity, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|error| format!("failed to connect to {socket_path}: {error}"))?;
    let request = format!(
        "GET /localapi/v0/whois?addr={client} {WHOIS_HTTP_VERSION_WITHOUT_CHUNKED_BODIES}\r\nHost: {LOCAL_API_HOST}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("failed to send the whois request: {error}"))?;
    let mut response = Vec::new();
    (&mut stream)
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut response)
        .await
        .map_err(|error| format!("failed to read the whois response: {error}"))?;
    parse_whois_response(&response)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::{is_tailnet_address, parse_whois_response, TailnetIdentity, TailnetWhois};

    const KNOWN_USER_RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\n\r\n\
        {\"UserProfile\":{\"LoginName\":\"aydin@\",\"DisplayName\":\"Aydin Aksel\"}}";
    const UNKNOWN_ADDRESS_RESPONSE: &[u8] = b"HTTP/1.0 404 Not Found\r\n\r\nno match\n";
    const SLOW_ANSWER: Duration = Duration::from_millis(100);

    struct FakeTailscaled {
        socket_path: PathBuf,
        lookups: Arc<AtomicUsize>,
    }

    impl Drop for FakeTailscaled {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_file(&self.socket_path) {
                eprintln!("failed to remove the fake tailscaled socket: {error}");
            }
        }
    }

    fn start_fake_tailscaled(name: &str, response: &'static [u8]) -> FakeTailscaled {
        let socket_path =
            std::env::temp_dir().join(format!("host-proxy-{name}-{}.sock", std::process::id()));
        if socket_path.exists() {
            std::fs::remove_file(&socket_path).unwrap();
        }
        let listener = UnixListener::bind(&socket_path).unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted_lookups = Arc::clone(&lookups);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted_lookups.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await.unwrap();
                    tokio::time::sleep(SLOW_ANSWER).await;
                    stream.write_all(response).await.unwrap();
                });
            }
        });
        FakeTailscaled {
            socket_path,
            lookups,
        }
    }

    fn whois_for(tailscaled: &FakeTailscaled) -> TailnetWhois {
        TailnetWhois::new(tailscaled.socket_path.to_string_lossy().into_owned())
    }

    fn tailnet_client() -> SocketAddr {
        "100.64.0.5:41641".parse().unwrap()
    }

    #[tokio::test]
    async fn concurrent_requests_from_one_address_share_a_single_lookup() {
        let tailscaled = start_fake_tailscaled("coalesced", KNOWN_USER_RESPONSE);
        let whois = whois_for(&tailscaled);

        let (first, second, third) = tokio::join!(
            whois.identify(tailnet_client()),
            whois.identify(tailnet_client()),
            whois.identify(tailnet_client()),
        );

        for identity in [first, second, third] {
            assert_eq!(identity.unwrap().login_name, "aydin@");
        }
        assert_eq!(tailscaled.lookups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_cached_identity_is_answered_without_asking_tailscaled() {
        let tailscaled = start_fake_tailscaled("cached", KNOWN_USER_RESPONSE);
        let whois = whois_for(&tailscaled);

        whois.identify(tailnet_client()).await.unwrap();
        whois.identify(tailnet_client()).await.unwrap();

        assert_eq!(tailscaled.lookups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_cached() {
        let tailscaled = start_fake_tailscaled("failed", UNKNOWN_ADDRESS_RESPONSE);
        let whois = whois_for(&tailscaled);

        assert_eq!(whois.identify(tailnet_client()).await, None);
        assert_eq!(whois.identify(tailnet_client()).await, None);

        assert_eq!(tailscaled.lookups.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_client_outside_the_tailnet_is_never_looked_up() {
        let tailscaled = start_fake_tailscaled("outside", KNOWN_USER_RESPONSE);
        let whois = whois_for(&tailscaled);

        assert_eq!(
            whois.identify("203.0.113.7:443".parse().unwrap()).await,
            None
        );
        assert_eq!(tailscaled.lookups.load(Ordering::SeqCst), 0);
    }

    fn parsed(address: &str) -> IpAddr {
        address.parse().expect("invalid test address")
    }

    #[test]
    fn tailnet_addresses_are_the_cgnat_range_and_the_tailscale_ipv6_prefix() {
        assert!(is_tailnet_address(parsed("100.64.0.5")));
        assert!(is_tailnet_address(parsed("100.127.255.254")));
        assert!(is_tailnet_address(parsed("fd7a:115c:a1e0::5")));
        assert!(is_tailnet_address(parsed("::ffff:100.64.0.5")));
        assert!(!is_tailnet_address(parsed("10.0.0.2")));
        assert!(!is_tailnet_address(parsed("fd00::1")));
        assert!(!is_tailnet_address(parsed("8.8.8.8")));
    }

    #[test]
    fn a_successful_whois_names_the_user() {
        let response = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n\
            {\"Node\":{\"ID\":7},\"UserProfile\":{\"ID\":3,\"LoginName\":\"aydin@\",\"DisplayName\":\"Aydin Aksel\"}}";
        assert_eq!(
            parse_whois_response(response),
            Ok(TailnetIdentity {
                login_name: "aydin@".to_string(),
                display_name: "Aydin Aksel".to_string(),
            })
        );
    }

    #[test]
    fn a_missing_display_name_leaves_it_empty() {
        let response =
            b"HTTP/1.0 200 OK\r\n\r\n{\"UserProfile\":{\"LoginName\":\"stephanieaksel@\"}}";
        assert_eq!(
            parse_whois_response(response).map(|identity| identity.display_name),
            Ok(String::new())
        );
    }

    #[test]
    fn an_unknown_address_is_an_error() {
        let response = b"HTTP/1.0 404 Not Found\r\n\r\nno match for IP:port\n";
        let error = parse_whois_response(response).unwrap_err();
        assert!(error.contains("404"), "unexpected error: {error}");
    }
}
