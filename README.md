# opendal-socks5-layer

[![CI](https://github.com/Kilerd/opendal-socks5-layer/actions/workflows/ci.yml/badge.svg)](https://github.com/Kilerd/opendal-socks5-layer/actions/workflows/ci.yml)

An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic through a SOCKS5 proxy.

It is built on OpenDAL 0.55's `HttpClientLayer` mechanism: the layer replaces the operator's HTTP
client with one that dials through a SOCKS5 proxy, so every HTTP-based service (S3, OSS, COS, GCS,
WebDAV, OneDrive, Dropbox, ...) reaches its endpoint through the proxy.

## Usage

```rust
use opendal::services;
use opendal::Operator;
use opendal_socks5_layer::Socks5Config;

let op = Operator::new(services::S3::default().bucket("my-bucket"))?
    .layer(
        Socks5Config::new("127.0.0.1:1080")
            .with_auth("user", "secret") // optional proxy credentials
            .build_layer()?,
    )
    .finish();
```

`Socks5Layer` is `Clone`, so a single layer value can be reused across multiple operators.

## Configuration

| Method | Description |
| --- | --- |
| `new(address)` | `host:port`, or a full `socks5://` / `socks5h://` URL (a scheme in the URL wins) |
| `with_auth(user, pass)` | Username/password authentication for the proxy |
| `remote_dns(bool)` | `true` (default) uses `socks5h`, letting the proxy resolve DNS; `false` uses `socks5` and resolves locally |
| `connect_timeout(d)` | Timeout for establishing the connection to the proxy |
| `timeout(d)` | Overall per-request timeout |

`build_client()` returns the underlying `opendal::raw::HttpClient`, and `apply(reqwest::ClientBuilder)`
exposes the reqwest-level seam for composing the proxy with custom root certificates, connection pool
tuning, and so on.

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

The integration test `tests/socks5_e2e.rs` starts a minimal SOCKS5 server and an origin HTTP server,
verifies that traffic really goes through the proxy and that authentication is negotiated correctly,
and asserts that an unreachable proxy makes the request fail — that is, there is no silent fallback
to a direct connection.

## License

Apache-2.0
