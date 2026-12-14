# Host Proxy

A [Pingora](https://github.com/cloudflare/pingora) reverse proxy that owns
ports 80 and 443 on a host and routes requests to upstream services by
hostname. One instance runs per public-facing server; the route table is
configuration, so the same binary serves every host.

- Port 443 terminates TLS and selects a certificate per connection by SNI, so
  you can load several certificates and each must merely cover the hostnames
  it serves.
- Port 80 only redirects to HTTPS.
- Both ports listen on IPv4 and IPv6. IPv6 clients only arrive once the
  routed hostnames publish AAAA records; without them nothing changes.
  Private routes accept IPv6 loopback and unique local addresses
  (`fc00::/7`, which covers Tailscale's IPv6 range).
- Hostname matching is exact. Requests for unrouted hosts receive a 404 and
  never reach an upstream.

## Route Kinds

A route is one of:

- **Proxy** the request to an upstream `host:port`.
- **Private proxy**, which additionally rejects clients that are not on
  loopback, an RFC 1918 network, or the Tailscale CGNAT range (`100.64.0.0/10`)
  with a 403.
- **Authenticated proxy**, which additionally requires an
  `Authorization: Bearer <token>` header whose token's SHA-256 digest is
  listed in a file, and answers 401 otherwise. Only digests are configured,
  so the file reveals no token and can live in public configuration; compute
  one with `printf %s "$token" | sha256sum`. Digests are compared in constant
  time and the file may list several, so a token can be rotated by adding the
  replacement's digest, moving every client over, and only then removing the
  old one. The file is re-read on reload (see below) and on `SIGHUP`, so
  changes take effect without dropping connections. Suits
  machine-to-machine endpoints that must be publicly reachable; access and
  authentication compose, so a route can require both.
Any proxied route can also **identify tailnet users**: host-proxy asks the
local tailscaled which tailnet user each client is, through its `whois` API, and
passes the answer upstream in `X-Tailnet-User-Login` and `X-Tailnet-User-Name`.
Only clients with tailnet addresses are looked up, answers are cached for a
minute per address, and a client that cannot be identified is forwarded without
the headers rather than refused. Every route strips those headers from client
requests, whether or not it identifies anyone, so an upstream can trust them.
A host with no identifying route never contacts tailscaled. Pair it with a
private route so only tailnet clients reach the upstream at all.

Any proxied route can also **forward every protocol upgrade**. Pingora forwards
only WebSocket upgrades by default and strips the `Upgrade` and `Connection`
headers from any other, so a Tailscale control server such as Headscale, whose
clients upgrade to `tailscale-control-protocol`, answers those requests with a
500. With it, upgrade requests reach the upstream with every hop-by-hop header
as the client sent it, and after the upstream switches protocols the connection
carries raw bytes both ways. Set it only for an upstream that expects those
headers.
Pingora closes an upgraded connection once its client has sent nothing for 60
seconds, so a protocol that idles longer than that reconnects. Tailscale's
control connection sends often enough to stay open; its DERP relay connections
do not, which is why a tailnet behind host-proxy should relay through
Tailscale's DERP servers rather than Headscale's embedded one.

Every proxied route **tells browsers to use HTTPS only**, with
`Strict-Transport-Security: max-age=31536000` on each response, unless the
upstream already sends that header, in which case its own value is kept. A
route can set its own value, such as
`max-age=63072000; includeSubDomains; preload`, or send none. Add
`includeSubDomains` or `preload` only once every subdomain serves HTTPS:
browsers enforce the header for its whole `max-age`, and leaving the preload
list takes months.

Any proxied route can also **accept only listed networks**: clients outside
them get a 403 before authentication or proxying, and are logged. It suits a
public route that only a known service should call, such as a provider's
published outbound ranges. It composes with the other rules, so a private route
with networks requires both.

Any proxied route can also **accept only listed paths**: a request whose path is
not exactly one of them gets a 403 before authentication or proxying. The query
string is not compared, and encoded or dot-segment variants are refused rather
than normalised. It suits an ingest route whose tokens should reach only the
write endpoints of a store that also serves reads.

Any proxied route can also **refuse listed paths**, and everything beneath
them, with a 403 before authentication or proxying. Because a block list is
only as strong as its matching, the requested path is normalized first:
percent-decoded, lowercased, with repeated slashes, backslashes and dot segments
resolved, so `/API//ws/` and `/api/%77s` are refused along with `/api/ws`. A
path that cannot be decoded is refused. The request itself is forwarded
unchanged. It suits keeping a public route away from an upstream's upload
endpoints while its downloads stay public.

An authenticated route can also **pass the token's identity upstream**. Each
line of its digest file then names the identity its token stands for after the
digest, such as `9f86…0a08 fbrmarble.pan`, and host-proxy sets that identity in
a chosen header, removing any value the client sent. An upstream can trust it,
for example as the `X-Scope-OrgID` tenant of Loki or Mimir, so each client can
only ever write as itself. Identities are letters, digits, `.`, `_` and `-`, at
most 150 characters.

- **Redirect**, which answers `301` with `Location: https://<target><path>`.
  TLS still terminates here, so a certificate covering the redirected
  hostname is required. The target is fixed configuration and is never taken
  from the request, so it cannot become an open redirect.

## Configuration

The `host-proxy` binary reads these environment variables:

- `HOST_PROXY_ROUTES`: comma-separated entries, each one of:
  - `hostname=host:port` — public proxy.
  - `hostname=host:port!private` — private proxy.
  - `hostname=host:port!bearer-sha256=/path/to/digests` — authenticated proxy.
  - `hostname=host:port!tailnet-identity` — proxy that identifies tailnet
    users.
  - `hostname=host:port!upgrades` — proxy that forwards every protocol
    upgrade, not only WebSocket.
  - `hostname=host:port!failures-only` — proxy that logs only its failed
    requests.
  - `hostname=host:port!hsts=max-age=63072000; includeSubDomains` — proxy that
    sends its own Strict-Transport-Security value, and
    `hostname=host:port!no-hsts` one that sends none.
  - `hostname=host:port!networks=192.0.2.0/24+2001:db8::/32` — proxy that
    accepts only clients inside the `+`-separated networks.
  - `hostname=host:port!paths=/loki/api/v1/push+/api/v1/push` — proxy that
    forwards only the `+`-separated paths.
  - `hostname=host:port!blocked-paths=/api/ws+/api/upload` — proxy that refuses
    the `+`-separated paths and everything beneath them.
  - `hostname=host:port!bearer-sha256=/path/to/digests!identity-header=X-Scope-OrgID`
    — authenticated proxy that passes each token's identity upstream.
  - `hostname=>targethost` — permanent redirect to `https://targethost`.

  Tags combine, so `hostname=host:port!private!bearer-sha256=/path/to/digests`
  requires both a private client address and a valid token.

  For example:
  `example.org=127.0.0.1:3000,admin.example.org=127.0.0.1:4000!private,www.example.org=>example.org`

- `HOST_PROXY_CERTIFICATES`: comma-separated `certificate_path:private_key_path`
  pairs, one per certificate to load.

- `HOST_PROXY_RATE_LIMIT_PER_SECOND` (optional): maximum requests per second
  accepted from a single client IP address. Clients over the limit receive a
  429 with `Retry-After: 1` before any routing or authentication work
  happens. Unset means no rate limiting; the NixOS module defaults to 100.

- `HOST_PROXY_SCANNER_TRAPS` (optional): `+`-separated patterns for path
  segments only scanners request, such as `wp-*+.env+*.php+*xmlrpc*`, which
  turns on scanner banning. A `*` at either end stands for any text within the
  segment, so `wp-admin` matches exactly, `*.php` matches endings, `wp-*`
  beginnings and `*xmlrpc*` anything containing it, ignoring case, on the
  percent-decoded path with its dot segments resolved. A path that still climbs
  to a parent with `..` after decoding is a probe whatever the traps. A probe is
  answered 404 without reaching an upstream. A client that makes
  `HOST_PROXY_SCANNER_BAN_AFTER_PROBES` such requests within an hour (default 5)
  is refused with 403 on every route for `HOST_PROXY_SCANNER_BAN_SECONDS`
  (default 86400), logged once as a `proxy.client.banned` event. Its refused
  requests are counted but not logged. Private and tailnet clients are never
  trapped or banned. Probes are counted with `pingora-limits` and bans held in
  `pingora-memory-cache`, both bounded in memory, and bans end when the proxy
  restarts.

- `HOST_PROXY_HTTPS_ADDRESSES` and `HOST_PROXY_HTTP_ADDRESSES` (optional):
  comma-separated `host:port` addresses to listen on for HTTPS and for the
  HTTP redirect. Default to `0.0.0.0:443,[::]:443` and `0.0.0.0:80,[::]:80`.

- `HOST_PROXY_TAILSCALED_SOCKET` (optional): the tailscaled socket that
  identifying routes ask. Defaults to `/run/tailscale/tailscaled.sock`.

- `HOST_PROXY_METRICS_ADDRESS` (optional): `host:port` to serve Prometheus
  metrics on, e.g. `127.0.0.1:9184`. The endpoint carries no authentication
  of its own, so bind it to loopback or a private interface. Alongside the
  process metrics, `host_proxy_http_requests_total` counts requests by
  routed hostname and response status,
  `host_proxy_http_request_duration_seconds` is a histogram of how long each
  request took by routed hostname, and
  `host_proxy_rate_limited_requests_total` counts 429s from the rate limit,
  `host_proxy_scanner_bans_total` counts clients banned for probing, and
  `host_proxy_banned_requests_total` counts requests refused from them,
  `host_proxy_certificates_not_issued` counts certificates skipped at startup
  because their files did not exist yet. The
  histogram leaves out upgraded connections, whose time is how long the
  connection stayed open rather than how fast it was answered.
  Every request is also logged as a structured `proxy.request.completed`
  event with method, hostname, path, status, and client address.

## NixOS

The flake exposes `nixosModules.default`:

```nix
services.hostProxy = {
  enable = true;
  routes = {
    "example.org" = { upstreamAddress = "127.0.0.1:3000"; };
    "admin.example.org" = { upstreamAddress = "127.0.0.1:4000"; access = "private"; };
    "ingest.example.org" = {
      upstreamAddress = "127.0.0.1:5000";
      bearerTokenDigests = [ "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" ];
    };
    "tools.example.org" = {
      upstreamAddress = "127.0.0.1:6000";
      access = "private";
      identifyTailnetUsers = true;
    };
    "connector.example.org" = {
      upstreamAddress = "127.0.0.1:7000";
      allowedClientNetworks = [ "192.0.2.0/24" "2001:db8::/32" ];
    };
    "logs.example.org" = {
      upstreamAddress = "127.0.0.1:3100";
      allowedPaths = [ "/loki/api/v1/push" ];
      identityHeader = "X-Scope-OrgID";
      bearerTokenDigestsByIdentity = {
        "fbrmarble.pan" = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
      };
    };
    "www.example.org" = { redirectTo = "example.org"; };
  };
  certificates = [
    {
      certificateFile = "/var/lib/acme/example.org/fullchain.pem";
      privateKeyFile = "/var/lib/acme/example.org/key.pem";
    }
  ];
};
```

Each route sets exactly one of `upstreamAddress` or `redirectTo`.

## Logs

Logging goes through
[service-telemetry](https://github.com/aydinaksel/service-telemetry). Under
systemd every event is one JSON line on standard error with its name under
`event` and its fields at the top level, and on a terminal it is colored text.
host-proxy never ships its own logs: the journal and the host's log shipper do,
so a slow or unreachable log store cannot reach the proxy.

Every request is exactly one `proxy.request.completed` line, written when the
request ends, carrying `http.request.method`, `server.address` (the requested
hostname, also for unrouted requests), `url.path`,
`http.response.status_code`, `http.response.body.size`,
`duration_milliseconds`, `client.address`, `error.message`, and
`proxy.outcome`, which says how it ended: `proxied`, `redirected`,
`rate_limited`, `host_missing`, `unrouted`, `private_route_forbidden`,
`client_network_forbidden`, `path_forbidden` or `unauthenticated`. A client
that gave up before any response is logged as 499.

A route can **log only failures**: its 4xx and 5xx responses, 499s, and
requests that got no response. Successes still count in
`host_proxy_http_requests_total`. It suits an ingest endpoint whose successful
pushes would otherwise be most of the log.

Failed TLS and HTTP/2 handshakes, which internet scanners cause by the
thousand, are left out by default. `RUST_LOG` replaces the default filter, so
`RUST_LOG=info` brings them back.

## Reloads and Zero-Downtime Upgrades

`systemctl reload host-proxy` performs a full zero-downtime replacement using
Pingora's graceful upgrade: a new process starts, takes over the listening
sockets from the old one, and the old process finishes its in-flight requests
before exiting. No request is dropped, and the new process picks up
everything: a new binary, changed routes, renewed certificates, and rotated
bearer token digests. The NixOS module marks the unit `reloadIfChanged`, so
`nixos-rebuild switch` upgrades the running proxy the same way, and ACME's
`reloadServices` picks up renewed certificates through it.

A connection that outlives the old process, such as an upgraded Tailscale
control connection, is closed once Pingora's five-minute grace period ends,
and its client reconnects to the new process.

Before it touches the running process, a reload starts the new one with
`--test`, which loads the routes, certificates, and digest files exactly as a
real start would and exits without listening. If that fails, the reload fails
and the old process keeps serving, so a bad certificate or an empty digest file
never takes the proxy down.

A certificate whose certificate and key files are both missing is one ACME has
not issued yet, as for a hostname added in the same deploy, since ACME only
writes it after the deploy reloads the proxy. It is skipped with a
`proxy.certificate.not_issued` warning rather than failing the reload, its
hostnames get the first issued certificate meanwhile, and ACME's reload after
issuing picks it up. A certificate missing only one of its files still fails,
as does a proxy none of whose certificates exist.

Sending `SIGHUP` directly to the process re-reads only the bearer token digest
files in place, without replacing the process.

## License

MIT, see [LICENSE](LICENSE).
