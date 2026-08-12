# opendal-proxy-layer

[![CI](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml/badge.svg)](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml)

An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic through an HTTP or SOCKS5
proxy.

It is built on OpenDAL 0.55's `HttpClientLayer` mechanism: the layer replaces the operator's HTTP
client with one that dials through the proxy, so every HTTP-based service (S3, OSS, COS, GCS, WebDAV,
OneDrive, Dropbox, ...) reaches its endpoint through it.

## Usage

```rust
use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::ProxyConfig;

let op = Operator::new(services::S3::default().bucket("my-bucket"))?
    .layer(
        ProxyConfig::socks5("127.0.0.1:1080")
            .with_auth("user", "secret") // optional proxy credentials
            .build_layer()?,
    )
    .finish();
```

`ProxyLayer` is `Clone`, so a single layer value can be reused across multiple operators.

## Choosing a proxy

```rust
use opendal_proxy_layer::ProxyConfig;

ProxyConfig::socks5("127.0.0.1:1080"); // SOCKS5
ProxyConfig::http("127.0.0.1:8080");   // HTTP proxy
ProxyConfig::https("127.0.0.1:8443");  // HTTP proxy reached over TLS

// Or parse a URL straight from configuration, credentials included.
ProxyConfig::from_url("socks5h://user:secret@127.0.0.1:1080")?;
```

`from_url` accepts the `http`, `https`, `socks5` and `socks5h` schemes. Note that `https` refers to
the hop to the proxy itself — a plain `http` proxy still serves HTTPS destinations via CONNECT.

## Configuration

| Method | Description |
| --- | --- |
| `socks5` / `http` / `https` | Proxy protocol and `host:port` |
| `from_url(url)` | Full proxy URL, optionally with `user:pass@` userinfo |
| `with_auth(user, pass)` | Username/password authentication; overrides userinfo from a URL |
| `remote_dns(bool)` | SOCKS5 only: `true` (default) uses `socks5h` and lets the proxy resolve DNS; `false` uses `socks5` and resolves locally |
| `connect_timeout(d)` | Timeout for establishing the connection to the proxy |
| `timeout(d)` | Overall per-request timeout |

`build_client()` returns the underlying `opendal::raw::HttpClient`, and `apply(reqwest::ClientBuilder)`
exposes the reqwest-level seam for composing the proxy with custom root certificates, connection pool
tuning, and so on.

Credentials are never rendered: the `Debug` impl redacts both `with_auth` values and userinfo
embedded in a URL, and no error message echoes the raw address.

## Notes

- Only HTTP-based services are affected. Services without a transport (`fs`, `memory`) and services
  with their own non-HTTP transport (`ftp`, `sftp`) are unaffected — applying the layer is harmless
  there, but it does nothing.
- The layer *replaces* the operator's HTTP client rather than wrapping it, so apply it before other
  layers that customize the client. Layers that sit above the HTTP client (retry, logging, metrics)
  are unaffected.

## Features and TLS

The reqwest TLS backend must match the one OpenDAL is compiled with, so that Cargo unifies both to a
single reqwest:

- `rustls-tls` (default) — matches OpenDAL's default `reqwest/rustls-tls`.
- `native-tls` — enable it with `default-features = false` if OpenDAL uses native-tls.

## Versions

Targets `opendal = 0.55` (MSRV 1.85). `HttpClientLayer` has been the officially recommended mechanism
since OpenDAL 0.54, replacing the deprecated `Operator::update_http_client`.

## Testing

```bash
cargo test
```

The integration test `tests/proxy_e2e.rs` starts a minimal SOCKS5 server and a minimal HTTP proxy
alongside an origin HTTP server. It verifies that traffic really goes through the proxy, that
authentication is negotiated correctly for both protocols (including credentials taken from a URL),
and that an unreachable proxy makes the request fail — that is, there is no silent fallback to a
direct connection.

## License

Apache-2.0
