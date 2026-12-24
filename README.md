# opendal-proxy-layer

[![CI](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml/badge.svg)](https://github.com/Kilerd/opendal-proxy-layer/actions/workflows/ci.yml)

An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic through an HTTP or SOCKS5
proxy.

The layer replaces the operator's HTTP transport with one that dials through the proxy, so every
HTTP-based service (S3, OSS, COS, GCS, WebDAV, OneDrive, Dropbox, ...) reaches its endpoint through
it.

It depends on `opendal-core` rather than the `opendal` facade — a layer needs none of the services.
Since the facade re-exports core, the layer applies to an `Operator` obtained from either crate.

## Usage

```rust
use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::ProxyConfig;

let op = Operator::new(services::S3::default().bucket("my-bucket"))?.layer(
    ProxyConfig::socks5("127.0.0.1:1080")
        .with_auth("user", "secret") // optional proxy credentials
        .build_layer()?,
);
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

`build_transport()` returns the `HttpTransporter` for installing on an `OperationContext` directly,
`build_client()` returns the underlying `reqwest::Client`, and `apply(reqwest::ClientBuilder)`
exposes the reqwest-level seam for composing the proxy with custom root certificates, connection pool
tuning, and so on.

Credentials are never rendered: the `Debug` impl redacts both `with_auth` values and userinfo
embedded in a URL, and no error message echoes the raw address.

## Notes

- Only HTTP-based services are affected. Services without a transport (`fs`, `memory`) and services
  with their own non-HTTP transport (`ftp`, `sftp`) are unaffected — applying the layer is harmless
  there, but it does nothing.
- The layer *replaces* the HTTP transport rather than wrapping it — a proxy decides how connections
  are made, so there is nothing to forward to. Apply it before other layers that customize the
  transport. Layers that sit above the transport (retry, logging, metrics) are unaffected.

## Features and TLS

The reqwest TLS backend must match the one OpenDAL is compiled with, so that Cargo unifies both to a
single reqwest:

- `rustls` (default) — matches OpenDAL's default reqwest transport.
- `native-tls` — enable it with `default-features = false` if OpenDAL uses native-tls.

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

## License

Apache-2.0
