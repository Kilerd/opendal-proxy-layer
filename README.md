# opendal-proxy-layer

[![CI](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml/badge.svg)](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml)

An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic through an HTTP or SOCKS5
proxy.

The layer replaces the operator's HTTP transport with one that dials through the proxy, so
HTTP-based services (S3, OSS, COS, GCS, WebDAV, OneDrive, Dropbox, ...) route their OpenDAL HTTP
transport traffic through it.

It depends on `opendal-core` rather than the `opendal` facade — a layer needs none of the services.
Since the facade re-exports core, the layer applies to an `Operator` obtained from either crate.

## Usage

This crate is not yet published on crates.io; add it as a git dependency alongside `opendal` (with
the service feature you need, such as `services-s3`):

```toml
[dependencies]
opendal = { version = "0.59", features = ["services-s3"] }
opendal-proxy-layer = { git = "https://github.com/Kilerd/opendal-proxy-layer" }
```

```rust
use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::ProxyConfig;

let op = Operator::new(
    services::S3::default()
        .bucket("my-bucket")
        .region("us-east-1"),
)?
.layer(
    ProxyConfig::socks5("127.0.0.1:1080")
        .with_auth("user", "secret") // optional proxy credentials
        .build_layer()?,
);
```

`ProxyLayer` is `Clone`, so a single layer value can be reused across multiple operators.

## Choosing a proxy

```rust
use opendal_proxy_layer::{ProxyConfig, ProxyLayer};

ProxyConfig::socks5("127.0.0.1:1080"); // SOCKS5
ProxyConfig::http("127.0.0.1:8080");   // HTTP proxy
ProxyConfig::https("127.0.0.1:8443");  // HTTP proxy reached over TLS

// Or parse a URL straight from configuration, credentials included.
ProxyConfig::from_url("socks5h://user:secret@127.0.0.1:1080")?;

// Explicitly bypass all proxies (ignores system proxy settings and env vars).
let direct = ProxyLayer::direct()?;
```

`from_url` accepts the `http`, `https`, `socks5` and `socks5h` schemes. Note that `https` refers to
the hop to the proxy itself — a plain `http` proxy still serves HTTPS destinations via CONNECT.

## Configuration

| Method | Description |
| --- | --- |
| `socks5` / `http` / `https` | Proxy protocol and `host:port` |
| `from_url(url)` | Full proxy URL, optionally with `user:pass@` userinfo |
| `with_auth(user, pass)` | Username/password authentication; overrides userinfo from a URL |
| `no_proxy(list)` | Comma-separated exclusion list using `reqwest::NoProxy` rules |
| `remote_dns(bool)` | SOCKS5 only: `true` (default) uses `socks5h` and lets the proxy resolve DNS; `false` uses `socks5` and resolves locally |
| `connect_timeout(d)` | Timeout for establishing the connection to the proxy |
| `timeout(d)` | Overall per-request timeout |

`build_layer_with(reqwest::ClientBuilder)` and `build_transport_with(reqwest::ClientBuilder)` let
you compose the proxy with custom reqwest settings (custom root certificates, connection pool
tuning, and so on) while keeping `proxy_error` classification intact. Any proxy previously set on
the `ClientBuilder` is replaced by this config. `build_transport()`, `build_client()`, and
`apply(reqwest::ClientBuilder)` are also available when you only need the transport or underlying
client.

Credentials are never rendered: the `Debug` impl redacts both `with_auth` values and userinfo
embedded in a URL, and no error message echoes the raw address or password.

## Exclusion list (`no_proxy`)

```rust
use opendal_proxy_layer::ProxyConfig;

let layer = ProxyConfig::http("127.0.0.1:8080")
    .no_proxy("localhost, .corp.local, 127.0.0.1, 10.0.0.0/8, ::1")
    .build_layer()?;
```

`no_proxy` delegates directly to `reqwest::NoProxy` rules:

- **Supported**: comma-separated domains (with or without a leading `.`, matching both the domain
  and its subdomains, case-insensitive), bare IPv4/IPv6 addresses (`127.0.0.1`, `::1`), IPv4/IPv6
  CIDR ranges (`192.168.1.0/24`, `2001::/17`), and `*` for domain hostnames.
- **`*` and IP literals**: `*` only matches domain names, not IP literals. To exclude all IP
  literals as well, include `0.0.0.0/0, ::/0`.
- **No DNS lookup before matching**: IP and CIDR rules only match literal IP addresses in the
  target URL; hostnames are not resolved before checking the list.
- **Unsupported**: port numbers (`example.com:8080`), glob patterns (`*.example.com`, `192.168.*`),
  bracketed IPv6 entries in the list (`[::1]`), Windows `<local>`, and non-ASCII domain names
  (write internationalized domains in ASCII Punycode `xn--...` form).
- **Environment isolation**: when `no_proxy` is not called (or cleared with `no_proxy("")`), all
  traffic goes through the proxy. `NO_PROXY` / `no_proxy` environment variables never take effect
  automatically.

## Detecting proxy errors

```rust
use opendal::Operator;
use opendal_proxy_layer::{proxy_error, ProxyError, ProxyErrorKind};

async fn read_object(op: &Operator) -> opendal::Result<()> {
    if let Err(err) = op.read("path/to/file").await {
        match proxy_error(&err).map(ProxyError::kind) {
            Some(ProxyErrorKind::Unreachable) => { /* cannot reach proxy or bad https-proxy cert */ }
            Some(ProxyErrorKind::TimedOut) => { /* connect timeout through proxy */ }
            Some(ProxyErrorKind::AuthFailed) => { /* HTTP 407 or SOCKS5 auth failed */ }
            Some(ProxyErrorKind::Rejected) => { /* proxy connected but did not establish tunnel */ }
            None => { /* origin error, origin TLS error, bypassed host, or mid-stream disconnect */ }
            _ => {}
        }
        return Err(err);
    }
    Ok(())
}
```

- `ProxyErrorKind::Unreachable` — failed to reach the proxy (connection refused, proxy DNS failure,
  OS TCP timeout to the proxy, or TLS failure talking to an `https://` proxy).
- `ProxyErrorKind::TimedOut` — `connect_timeout` elapsed while establishing a connection through
  the proxy. Because `reqwest`'s connect timeout spans dialing the proxy, the proxy handshake, and
  the origin TLS handshake, it cannot tell which side stalled.
- `ProxyErrorKind::AuthFailed` — proxy authentication required or rejected (HTTP 407 on HTTP/HTTPS
  proxies, or SOCKS5 auth failure). Marked permanent (`!err.is_temporary()`) so OpenDAL's
  `RetryLayer` does not replay invalid credentials.
- `ProxyErrorKind::Rejected` — connected to the proxy, but the proxy did not establish the
  connection (non-200/407 HTTP `CONNECT`, SOCKS5 command error, malformed response, or immediate
  disconnect, including pointing at a non-proxy service on that port).
- **Retry semantics**: `Unreachable`, `TimedOut`, and `Rejected` preserve OpenDAL's original
  temporary status; `AuthFailed` is marked permanent; non-proxy errors are untouched.
- **Limitations**:
  - Classification relies on upstream `reqwest`/`hyper-util` error messages on a best-effort basis;
    if an upstream message is not recognized, `proxy_error(&err)` returns `None` and the original
    error is preserved intact.
  - If only `timeout()` (overall request timeout) is set without `connect_timeout()`, a stalled
    proxy is not tagged as `TimedOut`. Likewise, if a plaintext HTTP proxy accepts TCP and stalls
    before sending response headers, `connect_timeout()` has already succeeded and it is not tagged.
  - For plaintext `http://` targets over an HTTP/HTTPS proxy, HTTP 407 is intercepted as
    `AuthFailed` (which also matches an HTTP 407 returned by the origin itself, since the two are
    indistinguishable on plaintext HTTP), while proxy-generated 403/502 responses are
    indistinguishable from origin 403/502 responses and are not tagged. Over SOCKS5, HTTPS tunnels,
    or `no_proxy` hosts, HTTP 407 is left untouched as an origin response.
  - Mid-transfer response body disconnects are not tagged as proxy errors.
  - If an HTTP redirect inside `reqwest` crosses the `no_proxy` boundary, connect-phase error
    classification uses the request URI prior to the redirect. With an `https://` proxy, an
    `http://` → `https://` redirect that fails the origin's TLS check cannot be distinguished from
    a TLS error talking to the `https://` proxy itself.

## Notes

- Only HTTP-based services are affected. Services without a transport (`fs`, `memory`) and services
  with their own non-HTTP transport (`ftp`, `sftp`) are unaffected — applying the layer is harmless
  there, but it does nothing.
- Requests that do not use the operator's `HttpTransporter` bypass this layer. In OpenDAL 0.59,
  that includes `S3::detect_region` and the STS assume-role credential-exchange request when S3 is
  configured with `role_arn` (both use the process-wide default `HttpTransporter`), as well as
  Hugging Face (`hf`) uploads and downloads in the default `xet` mode (which use the XET client's
  own HTTP stack; setting `download_mode("http")` or a non-empty `HF_HUB_DISABLE_XET` routes
  downloads through the proxy).
- The layer *replaces* the HTTP transport rather than wrapping it — a proxy decides how connections
  are made, so there is nothing to forward to. Layers that wrap the HTTP transport — including
  metrics layers, `ConcurrentLimitLayer`, `TracingLayer`, and `HotpathLayer` — must be applied
  *after* `ProxyLayer`, or `ProxyLayer` will overwrite their transport wrapper. Layers that only
  sit above the transport (`RetryLayer`, `LoggingLayer`) are unaffected.

## Features and TLS

The reqwest TLS backend must match the one OpenDAL is compiled with, so that Cargo unifies both to a
single reqwest:

- `rustls` (default) — matches OpenDAL's default reqwest transport.
- `native-tls` — enable it with `default-features = false` if OpenDAL uses native-tls.

If both `rustls` and `native-tls` are enabled (for example via Cargo feature unification), `reqwest`
selects `native-tls` by default. If neither feature is enabled (`default-features = false` with no
TLS feature), the library compiles, but HTTPS requests fail because no TLS backend is compiled in.

## Versions

Targets `opendal-core = 0.59` (MSRV 1.91), and works with the `opendal` facade at the same version.

OpenDAL moved this seam more than once, so for the record: up to 0.53 a proxy could only be set per
service builder; 0.54 introduced `HttpClientLayer`; 0.58 removed it in favour of the `HttpTransport`
model, where a layer implements `Layer::apply_context` to swap the transport, and 0.59 keeps the
same `HttpTransport` model. This crate implements that model.

## Testing

```bash
cargo test
```

The integration test `tests/proxy_e2e.rs` starts a minimal SOCKS5 server and a minimal HTTP proxy
alongside origin HTTP and HTTPS servers. It verifies that traffic goes through the proxy (including
HTTP `CONNECT` tunneling for HTTPS targets), that authentication is negotiated and rejected
correctly for both protocols (including credentials from URL userinfo and `with_auth` overrides,
without leaking passwords in errors or `Debug` output), and that an unreachable proxy fails without
falling back to a direct connection. Those tests build the operator through the `opendal` facade,
which also proves a layer written against `opendal-core` is accepted there.

CI also runs `tests/real_proxies.rs` (skipped by default `cargo test`) on Linux against real
`apache2` (`mod_proxy` / `mod_proxy_connect`), `squid` (HTTP and `https://` proxy), and `dante`
(SOCKS5) daemons under both `rustls` and `native-tls`, covering S3 read/write/list, 64 MiB
transfers, `no_proxy`, and error classification. On Linux, install `apache2`, `squid-openssl`,
`dante-server`, and `apache2-utils` first, then run `./scripts/run-real-proxy-tests.sh`. The script
does not install packages or edit system configs — it writes temporary configs and logs under `/tmp`
and tears down only the daemons it started. By default outside CI, it skips the Dante SOCKS5
username-auth test (which requires `sudo` to create a temporary non-login system user with a random
name and password, removed on exit); pass `REAL_PROXY_ALLOW_TEMP_USER=1` to opt in locally.

## License

Apache-2.0
