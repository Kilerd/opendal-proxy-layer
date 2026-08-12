//! An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic
//! through a SOCKS5 proxy.
//!
//! [`Socks5Layer`] builds a proxy-configured HTTP client and installs it into
//! the operator, so every HTTP-based service (S3, OSS, COS, GCS, WebDAV,
//! OneDrive, Dropbox, ...) reaches its endpoint through the proxy.
//!
//! # Example
//!
//! ```no_run
//! use opendal::services;
//! use opendal::Operator;
//! use opendal_socks5_layer::Socks5Config;
//!
//! let op = Operator::new(services::S3::default().bucket("my-bucket"))?
//!     .layer(
//!         Socks5Config::new("127.0.0.1:1080")
//!             .with_auth("user", "secret") // optional proxy credentials
//!             .build_layer()?,
//!     )
//!     .finish();
//! # Ok::<(), opendal::Error>(())
//! ```
//!
//! # Notes
//!
//! - Only HTTP-based services are affected. Transport-less services (`fs`,
//!   `memory`) and services with their own non-HTTP transport (`ftp`, `sftp`)
//!   ignore the proxy; layering is harmless but has no effect there.
//! - The layer *replaces* the operator's HTTP client rather than wrapping it,
//!   so apply it before other layers that customize the client. Layers that
//!   operate above the HTTP client (retry, logging, metrics) are unaffected.

// We deliberately return `opendal::Result` to stay consistent with OpenDAL's
// own API surface; its `Error` is a large enum, which trips this lint.
#![allow(clippy::result_large_err)]

use std::time::Duration;

use opendal::layers::HttpClientLayer;
use opendal::raw::Access;
use opendal::raw::HttpClient;
use opendal::raw::Layer;
use opendal::Error;
use opendal::ErrorKind;
use opendal::Result;

/// Configuration for the SOCKS5 proxy.
///
/// DNS is resolved on the proxy side by default (`socks5h`), which is almost
/// always what you want: it avoids leaking DNS queries and lets the proxy
/// resolve names only it can reach. Call [`remote_dns(false)`](Self::remote_dns)
/// to resolve locally (`socks5`) instead.
#[derive(Clone)]
pub struct Socks5Config {
    /// Proxy endpoint. Either `host:port` (the scheme is derived from
    /// [`remote_dns`](Self::remote_dns)) or a full `socks5://` / `socks5h://`
    /// URL, in which case the embedded scheme wins.
    address: String,
    /// Optional username/password authentication for the proxy.
    auth: Option<(String, String)>,
    /// `true` -> `socks5h` (proxy-side DNS); `false` -> `socks5` (local DNS).
    remote_dns: bool,
    /// Timeout for establishing the connection to the proxy.
    connect_timeout: Option<Duration>,
    /// Overall per-request timeout.
    timeout: Option<Duration>,
}

impl Socks5Config {
    /// Create a config for the proxy reachable at `address`.
    ///
    /// `address` is normally `host:port` (e.g. `"127.0.0.1:1080"`). A full
    /// `socks5://` / `socks5h://` URL is also accepted and its scheme takes
    /// precedence over [`remote_dns`](Self::remote_dns).
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            auth: None,
            remote_dns: true,
            connect_timeout: None,
            timeout: None,
        }
    }

    /// Set username/password authentication for the proxy.
    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.auth = Some((username.into(), password.into()));
        self
    }

    /// Choose where DNS resolution happens.
    ///
    /// `true` (default) uses `socks5h`: the proxy resolves hostnames.
    /// `false` uses `socks5`: the client resolves and sends an IP to the proxy.
    pub fn remote_dns(mut self, remote: bool) -> Self {
        self.remote_dns = remote;
        self
    }

    /// Timeout for establishing the TCP connection to the proxy.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Overall per-request timeout applied to the underlying client.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The fully-qualified proxy URL that will be handed to reqwest.
    fn proxy_url(&self) -> String {
        if self.address.contains("://") {
            self.address.clone()
        } else {
            let scheme = if self.remote_dns { "socks5h" } else { "socks5" };
            format!("{scheme}://{}", self.address)
        }
    }

    /// Build the [`reqwest::Proxy`] described by this config.
    fn proxy(&self) -> Result<reqwest::Proxy> {
        let mut proxy = reqwest::Proxy::all(self.proxy_url()).map_err(|err| {
            Error::new(ErrorKind::ConfigInvalid, "invalid socks5 proxy address")
                .with_context("address", self.address.clone())
                .set_source(err)
        })?;
        if let Some((username, password)) = &self.auth {
            proxy = proxy.basic_auth(username, password);
        }
        Ok(proxy)
    }

    /// Apply this proxy (and any timeouts) onto an existing [`reqwest::ClientBuilder`].
    ///
    /// Use this when you need to compose the proxy with your own reqwest
    /// settings (custom root certificates, connection pool tuning, ...).
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        let mut builder = builder.proxy(self.proxy()?);
        if let Some(timeout) = self.connect_timeout {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        Ok(builder)
    }

    /// Build an OpenDAL [`HttpClient`] whose traffic is routed through this proxy.
    ///
    /// Prefer [`build_layer`](Self::build_layer); this is the escape hatch for
    /// composing the client with other OpenDAL machinery yourself.
    pub fn build_client(&self) -> Result<HttpClient> {
        let client = self
            .apply(reqwest::Client::builder())?
            .build()
            .map_err(|err| {
                Error::new(ErrorKind::Unexpected, "failed to build socks5 http client")
                    .set_source(err)
            })?;
        // `reqwest::Client` implements `HttpFetch`, so this is the supported
        // path; `HttpClient::build` is deprecated since 0.55.
        Ok(HttpClient::with(client))
    }

    /// Build the [`Socks5Layer`] described by this config.
    ///
    /// Fails if the proxy address is malformed or the HTTP client cannot be
    /// built, so applying the returned layer is infallible.
    pub fn build_layer(&self) -> Result<Socks5Layer> {
        Ok(Socks5Layer::new(self.build_client()?))
    }
}

/// Redacts the proxy credentials so they never leak into logs.
impl std::fmt::Debug for Socks5Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Config")
            .field("address", &self.address)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .field("remote_dns", &self.remote_dns)
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// An OpenDAL [`Layer`] that routes the operator's HTTP traffic through a
/// SOCKS5 proxy.
///
/// Build one via [`Socks5Config::build_layer`].
#[derive(Clone)]
pub struct Socks5Layer {
    inner: HttpClientLayer,
}

impl Socks5Layer {
    /// Wrap an already-built proxy [`HttpClient`] as a layer.
    ///
    /// Most callers want [`Socks5Config::build_layer`] instead.
    pub fn new(client: HttpClient) -> Self {
        Self {
            inner: HttpClientLayer::new(client),
        }
    }
}

impl<A: Access> Layer<A> for Socks5Layer {
    // Reuse OpenDAL's own pass-through accessor. It is not exported by name,
    // so we project it through the associated type.
    type LayeredAccess = <HttpClientLayer as Layer<A>>::LayeredAccess;

    fn layer(&self, inner: A) -> Self::LayeredAccess {
        self.inner.layer(inner)
    }
}

impl std::fmt::Debug for Socks5Layer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Layer").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_remote_dns() {
        assert_eq!(
            Socks5Config::new("127.0.0.1:1080").proxy_url(),
            "socks5h://127.0.0.1:1080"
        );
    }

    #[test]
    fn local_dns_uses_socks5_scheme() {
        let cfg = Socks5Config::new("127.0.0.1:1080").remote_dns(false);
        assert_eq!(cfg.proxy_url(), "socks5://127.0.0.1:1080");
    }

    #[test]
    fn explicit_scheme_is_preserved() {
        // A full URL wins over the remote_dns flag.
        let cfg = Socks5Config::new("socks5://proxy.internal:1080").remote_dns(true);
        assert_eq!(cfg.proxy_url(), "socks5://proxy.internal:1080");
    }

    #[test]
    fn builds_layer_without_auth() {
        assert!(Socks5Config::new("127.0.0.1:1080").build_layer().is_ok());
    }

    #[test]
    fn builds_layer_with_auth_and_timeouts() {
        let layer = Socks5Config::new("127.0.0.1:1080")
            .with_auth("user", "secret")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build_layer();
        assert!(layer.is_ok());
    }

    #[test]
    fn rejects_malformed_address() {
        // Spaces are not valid in a URL authority, so proxy construction fails.
        let err = Socks5Config::new("bad address with spaces").build_layer();
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().kind(), ErrorKind::ConfigInvalid);
    }

    #[test]
    fn debug_redacts_credentials() {
        let cfg = Socks5Config::new("127.0.0.1:1080").with_auth("user", "topsecret");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("topsecret"));
        assert!(rendered.contains("<redacted>"));
    }

    /// The layer must satisfy OpenDAL's `Layer` bound and keep the operator
    /// working end to end. Memory has no HTTP transport, so this asserts the
    /// layering itself is transparent rather than that traffic is proxied.
    #[tokio::test]
    async fn layer_applies_and_is_transparent() {
        let op = opendal::Operator::new(opendal::services::Memory::default())
            .unwrap()
            .layer(Socks5Config::new("127.0.0.1:1080").build_layer().unwrap())
            .finish();

        op.write("test", "data").await.unwrap();
        assert_eq!(op.read("test").await.unwrap().to_bytes(), "data");
    }
}
