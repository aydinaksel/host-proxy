use std::convert::Infallible;
use std::env;
use std::num::NonZeroU32;
use std::process::ExitCode;
use std::time::Duration;

use host_proxy::{
    Access, BlockedPath, Certificate, ClientNetwork, HeaderName, HostProxy, HostProxyError,
    ScannerBan, ScannerTrap,
};
use tracing::{event, Level};

const ROUTES_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_ROUTES";
const CERTIFICATES_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_CERTIFICATES";
const RATE_LIMIT_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_RATE_LIMIT_PER_SECOND";
const METRICS_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_METRICS_ADDRESS";
const SCANNER_TRAPS_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_SCANNER_TRAPS";
const SCANNER_BAN_AFTER_PROBES_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_SCANNER_BAN_AFTER_PROBES";
const SCANNER_BAN_SECONDS_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_SCANNER_BAN_SECONDS";
const DEFAULT_SCANNER_BAN_AFTER_PROBES: NonZeroU32 = NonZeroU32::new(5).unwrap();
const DEFAULT_SCANNER_BAN_DURATION: Duration = Duration::from_hours(24);
const TAILSCALED_SOCKET_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_TAILSCALED_SOCKET";
const HTTPS_ADDRESSES_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_HTTPS_ADDRESSES";
const HTTP_ADDRESSES_ENVIRONMENT_VARIABLE: &str = "HOST_PROXY_HTTP_ADDRESSES";
const TAILNET_IDENTITY_TAG: &str = "tailnet-identity";
const UPGRADES_TAG: &str = "upgrades";
const FAILURES_ONLY_TAG: &str = "failures-only";
const STRICT_TRANSPORT_SECURITY_TAG_PREFIX: &str = "hsts=";
const NO_STRICT_TRANSPORT_SECURITY_TAG: &str = "no-hsts";
const DEFAULT_LOG_FILTER: &str =
    "info,pingora_core::services::listening=off,pingora_core::apps=off";
const CLIENT_NETWORKS_TAG_PREFIX: &str = "networks=";
const ALLOWED_PATHS_TAG_PREFIX: &str = "paths=";
const BLOCKED_PATHS_TAG_PREFIX: &str = "blocked-paths=";
const IDENTITY_HEADER_TAG_PREFIX: &str = "identity-header=";
const LIST_SEPARATOR: char = '+';

fn required_environment_variable(name: &str) -> Result<String, HostProxyError> {
    env::var(name).map_err(|error| {
        HostProxyError::new(format!("environment variable {name} is required: {error}"))
    })
}

fn optional_environment_variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn address_list(name: &str) -> Option<Vec<String>> {
    optional_environment_variable(name).map(|addresses| {
        addresses
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(str::to_string)
            .collect()
    })
}

fn parse_client_networks(networks: &str) -> Result<Vec<ClientNetwork>, HostProxyError> {
    let parsed: Vec<ClientNetwork> = networks
        .split(LIST_SEPARATOR)
        .map(|network| {
            network
                .parse()
                .map_err(|error| HostProxyError::new(format!("{error}")))
        })
        .collect::<Result<_, _>>()?;
    if parsed.is_empty() {
        return Err(HostProxyError::new("the networks tag lists no networks"));
    }
    Ok(parsed)
}

fn parse_allowed_paths(paths: &str) -> Vec<String> {
    paths
        .split(LIST_SEPARATOR)
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_blocked_paths(paths: &str) -> Result<Vec<BlockedPath>, HostProxyError> {
    let parsed: Vec<BlockedPath> = paths
        .split(LIST_SEPARATOR)
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(|path| {
            path.parse()
                .map_err(|error: host_proxy::InvalidBlockedPath| {
                    HostProxyError::new(error.to_string())
                })
        })
        .collect::<Result<_, _>>()?;
    if parsed.is_empty() {
        return Err(HostProxyError::new("the blocked-paths tag lists no paths"));
    }
    Ok(parsed)
}

fn scanner_ban_from_environment() -> Result<Option<ScannerBan>, HostProxyError> {
    let Some(traps_text) = optional_environment_variable(SCANNER_TRAPS_ENVIRONMENT_VARIABLE) else {
        return Ok(None);
    };
    let traps: Vec<ScannerTrap> = traps_text
        .split(LIST_SEPARATOR)
        .map(str::trim)
        .filter(|trap| !trap.is_empty())
        .map(|trap| {
            trap.parse()
                .map_err(|error: host_proxy::InvalidScannerTrap| {
                    HostProxyError::new(error.to_string())
                })
        })
        .collect::<Result<_, _>>()?;
    let ban_after_probes =
        match optional_environment_variable(SCANNER_BAN_AFTER_PROBES_ENVIRONMENT_VARIABLE) {
            Some(text) => text.parse().map_err(|error| {
                HostProxyError::new(format!(
                    "invalid value {text:?} in {SCANNER_BAN_AFTER_PROBES_ENVIRONMENT_VARIABLE}, \
                 expected a positive integer: {error}"
                ))
            })?,
            None => DEFAULT_SCANNER_BAN_AFTER_PROBES,
        };
    let ban_duration = match optional_environment_variable(SCANNER_BAN_SECONDS_ENVIRONMENT_VARIABLE)
    {
        Some(text) => Duration::from_secs(text.parse().map_err(|error| {
            HostProxyError::new(format!(
                "invalid value {text:?} in {SCANNER_BAN_SECONDS_ENVIRONMENT_VARIABLE}, \
                 expected a number of seconds: {error}"
            ))
        })?),
        None => DEFAULT_SCANNER_BAN_DURATION,
    };
    Ok(Some(ScannerBan::new(traps, ban_after_probes, ban_duration)))
}

fn parse_identity_header(header: &str) -> Result<HeaderName, HostProxyError> {
    HeaderName::from_bytes(header.trim().as_bytes()).map_err(|error| {
        HostProxyError::new(format!("invalid identity header {header:?}: {error}"))
    })
}

fn add_route_entry(proxy: HostProxy, route_entry: &str) -> Result<HostProxy, HostProxyError> {
    let Some((hostname, target)) = route_entry.split_once('=') else {
        return Err(HostProxyError::new(format!(
            "invalid route entry {route_entry:?} in {ROUTES_ENVIRONMENT_VARIABLE}, \
             expected hostname=address, hostname=address!private, \
             hostname=address!bearer-sha256=/path/to/digests, hostname=address!tailnet-identity, hostname=address!upgrades, hostname=address!failures-only, hostname=address!no-hsts, \
             hostname=address!networks=192.0.2.0/24+198.51.100.0/24, \
             hostname=address!paths=/write+/push, hostname=address!blocked-paths=/api/upload+/api/ws, \
             hostname=address!identity-header=X-Scope-OrgID, \
             or hostname=>redirecthost"
        )));
    };

    let hostname = hostname.trim();
    if let Some(redirect_host) = target.strip_prefix('>') {
        return Ok(proxy.redirect(hostname, redirect_host.trim()));
    }
    let mut tags = target.split('!');
    let upstream_address = tags.next().unwrap_or(target).trim();
    Ok(RouteTags::parse(tags)?.apply(proxy, hostname, upstream_address))
}

#[derive(Default)]
enum StrictTransportSecurityChoice {
    #[default]
    Default,
    Off,
    Header(String),
}

#[derive(Default)]
struct RouteTags {
    access: Option<Access>,
    token_digest_file_path: Option<String>,
    identifies_tailnet_users: bool,
    forwards_upgrades: bool,
    logs_only_failures: bool,
    strict_transport_security: StrictTransportSecurityChoice,
    allowed_client_networks: Option<Vec<ClientNetwork>>,
    allowed_paths: Option<Vec<String>>,
    blocked_paths: Option<Vec<BlockedPath>>,
    identity_header: Option<HeaderName>,
}

impl RouteTags {
    fn parse<'tag>(tags: impl Iterator<Item = &'tag str>) -> Result<Self, HostProxyError> {
        let mut parsed = RouteTags::default();
        for tag in tags {
            parsed.read(tag.trim())?;
        }
        Ok(parsed)
    }

    fn read(&mut self, tag: &str) -> Result<(), HostProxyError> {
        if let Some(path) = tag.strip_prefix("bearer-sha256=") {
            self.token_digest_file_path = Some(path.trim().to_string());
        } else if tag == TAILNET_IDENTITY_TAG {
            self.identifies_tailnet_users = true;
        } else if tag == UPGRADES_TAG {
            self.forwards_upgrades = true;
        } else if tag == FAILURES_ONLY_TAG {
            self.logs_only_failures = true;
        } else if tag == NO_STRICT_TRANSPORT_SECURITY_TAG {
            self.strict_transport_security = StrictTransportSecurityChoice::Off;
        } else if let Some(value) = tag.strip_prefix(STRICT_TRANSPORT_SECURITY_TAG_PREFIX) {
            self.strict_transport_security =
                StrictTransportSecurityChoice::Header(value.trim().to_string());
        } else if let Some(networks) = tag.strip_prefix(CLIENT_NETWORKS_TAG_PREFIX) {
            self.allowed_client_networks = Some(parse_client_networks(networks)?);
        } else if let Some(paths) = tag.strip_prefix(BLOCKED_PATHS_TAG_PREFIX) {
            self.blocked_paths = Some(parse_blocked_paths(paths)?);
        } else if let Some(paths) = tag.strip_prefix(ALLOWED_PATHS_TAG_PREFIX) {
            self.allowed_paths = Some(parse_allowed_paths(paths));
        } else if let Some(header) = tag.strip_prefix(IDENTITY_HEADER_TAG_PREFIX) {
            self.identity_header = Some(parse_identity_header(header)?);
        } else {
            self.access = Some(match tag {
                "private" => Access::Private,
                "public" => Access::Public,
                other => {
                    return Err(HostProxyError::new(format!(
                        "unknown route tag {other:?}, expected 'private', 'public', \
                         'tailnet-identity', 'upgrades', 'failures-only', 'hsts=...', 'no-hsts', 'networks=...', 'paths=...', 'blocked-paths=...', 'identity-header=...', \
                         or 'bearer-sha256=/path/to/digests'"
                    )));
                }
            });
        }
        Ok(())
    }

    fn apply(self, proxy: HostProxy, hostname: &str, upstream_address: &str) -> HostProxy {
        let access = self.access.unwrap_or(Access::Public);
        let mut proxy = match self.token_digest_file_path {
            Some(path) => proxy.authenticated_route(hostname, upstream_address, access, path),
            None => proxy.route(hostname, upstream_address, access),
        };
        if self.identifies_tailnet_users {
            proxy = proxy.identify_tailnet_users(hostname);
        }
        if self.forwards_upgrades {
            proxy = proxy.forward_upgrades(hostname);
        }
        if self.logs_only_failures {
            proxy = proxy.log_only_failures(hostname);
        }
        match self.strict_transport_security {
            StrictTransportSecurityChoice::Default => {}
            StrictTransportSecurityChoice::Off => {
                proxy = proxy.strict_transport_security(hostname, None);
            }
            StrictTransportSecurityChoice::Header(value) => {
                proxy = proxy.strict_transport_security(hostname, Some(value));
            }
        }
        if let Some(networks) = self.allowed_client_networks {
            proxy = proxy.allow_clients_from(hostname, networks);
        }
        if let Some(paths) = self.allowed_paths {
            proxy = proxy.allow_paths(hostname, paths);
        }
        if let Some(paths) = self.blocked_paths {
            proxy = proxy.block_paths(hostname, paths);
        }
        if let Some(header) = self.identity_header {
            proxy = proxy.pass_token_identity(hostname, header);
        }
        proxy
    }
}

fn main() -> ExitCode {
    let _logging = match service_telemetry::logging::init(DEFAULT_LOG_FILTER) {
        Ok(logging) => logging,
        Err(error) => {
            eprintln!("setting up logging failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    match configure_and_run() {
        Ok(never) => match never {},
        Err(error) => {
            event!(
                name: "proxy.startup.failed",
                Level::ERROR,
                error.message = error.to_string(),
                "proxy failed to start: {{error.message}}",
            );
            ExitCode::FAILURE
        }
    }
}

fn configure_and_run() -> Result<Infallible, HostProxyError> {
    let route_specification = required_environment_variable(ROUTES_ENVIRONMENT_VARIABLE)?;
    let certificates_specification =
        required_environment_variable(CERTIFICATES_ENVIRONMENT_VARIABLE)?;

    let mut proxy = HostProxy::new();

    if let Some(rate_limit) = optional_environment_variable(RATE_LIMIT_ENVIRONMENT_VARIABLE) {
        let max_requests_per_second = rate_limit.parse().map_err(|error| {
            HostProxyError::new(format!(
                "invalid value {rate_limit:?} in {RATE_LIMIT_ENVIRONMENT_VARIABLE}, \
                 expected a positive integer: {error}"
            ))
        })?;
        proxy = proxy.rate_limit_per_second(max_requests_per_second);
    }

    if let Some(scanner_ban) = scanner_ban_from_environment()? {
        proxy = proxy.ban_scanners(scanner_ban);
    }

    if let Some(metrics_address) = optional_environment_variable(METRICS_ENVIRONMENT_VARIABLE) {
        proxy = proxy.metrics_address(metrics_address);
    }

    if let Some(socket_path) = optional_environment_variable(TAILSCALED_SOCKET_ENVIRONMENT_VARIABLE)
    {
        proxy = proxy.tailscaled_socket_path(socket_path);
    }

    if let Some(addresses) = address_list(HTTPS_ADDRESSES_ENVIRONMENT_VARIABLE) {
        proxy = proxy.https_addresses(addresses);
    }

    if let Some(addresses) = address_list(HTTP_ADDRESSES_ENVIRONMENT_VARIABLE) {
        proxy = proxy.http_addresses(addresses);
    }

    for route_entry in route_specification
        .split(',')
        .filter(|route_entry| !route_entry.is_empty())
    {
        proxy = add_route_entry(proxy, route_entry)?;
    }

    for certificate_entry in certificates_specification
        .split(',')
        .filter(|entry| !entry.is_empty())
    {
        let Some((certificate_path, private_key_path)) = certificate_entry.split_once(':') else {
            return Err(HostProxyError::new(format!(
                "invalid certificate entry {certificate_entry:?} in \
                 {CERTIFICATES_ENVIRONMENT_VARIABLE}, expected the form \
                 certificate_path:private_key_path"
            )));
        };
        proxy = proxy.certificate(Certificate::new(
            certificate_path.trim().to_string(),
            private_key_path.trim().to_string(),
        ));
    }

    proxy.run()
}
