//! An [OpenDAL](https://opendal.apache.org) layer that routes storage traffic
//! through an HTTP or SOCKS5 proxy.
//!
//! [`ProxyLayer`] replaces the operator's HTTP transport with one that dials
//! through a proxy, so HTTP-based services (S3, OSS, COS, GCS, WebDAV,
//! OneDrive, Dropbox, ...) route their OpenDAL HTTP transport traffic through
//! it.
//!
//! This crate depends on `opendal-core` rather than the `opendal` facade: a
//! layer needs none of the services. The facade re-exports core, so the layer
//! applies to an [`Operator`](opendal_core::Operator) obtained from either.
//!
//! # Example
//!
//! With the `services-s3` feature enabled on `opendal`:
//!
//! ```no_run
//! use opendal::services;
//! use opendal::Operator;
//! use opendal_proxy_layer::ProxyConfig;
//!
//! let op = Operator::new(
//!     services::S3::default()
//!         .bucket("my-bucket")
//!         .region("us-east-1"),
//! )?
//! .layer(
//!     ProxyConfig::socks5("127.0.0.1:1080")
//!         .with_auth("user", "secret") // optional proxy credentials
//!         .build_layer()?,
//! );
//! # Ok::<(), opendal::Error>(())
//! ```
//!
//! Use [`ProxyConfig::http`] for an HTTP proxy, [`ProxyConfig::from_url`]
//! when the proxy comes from configuration as a URL, or [`ProxyLayer::direct`]
//! to explicitly disable all proxies (including system proxy and env vars):
//!
//! ```
//! use opendal_proxy_layer::{ProxyConfig, ProxyLayer};
//!
//! let layer = ProxyConfig::http("127.0.0.1:8080")
//!     .no_proxy("localhost, 127.0.0.1, 10.0.0.0/8")
//!     .build_layer()?;
//! let from_env = ProxyConfig::from_url("socks5h://user:secret@127.0.0.1:1080")?.build_layer()?;
//! let direct = ProxyLayer::direct()?;
//! # Ok::<(), opendal_core::Error>(())
//! ```
//!
//! When an operation fails, [`proxy_error`] reports whether the configured
//! proxy caused the error:
//!
//! ```no_run
//! use opendal::services;
//! use opendal::Operator;
//! use opendal_proxy_layer::{proxy_error, ProxyConfig, ProxyError, ProxyErrorKind};
//!
//! # async fn example() -> opendal::Result<()> {
//! let op = Operator::new(services::Http::default().endpoint("https://example.com"))?.layer(
//!     ProxyConfig::http("127.0.0.1:8080").build_layer()?,
//! );
//! if let Err(err) = op.read("/file").await {
//!     match proxy_error(&err).map(ProxyError::kind) {
//!         Some(ProxyErrorKind::Unreachable) => { /* proxy unreachable or bad https-proxy cert */ }
//!         Some(ProxyErrorKind::TimedOut) => { /* connect timeout through proxy */ }
//!         Some(ProxyErrorKind::AuthFailed) => { /* 407 or SOCKS5 auth failed */ }
//!         Some(ProxyErrorKind::Rejected) => { /* proxy refused or failed to open tunnel */ }
//!         None => { /* origin error, origin TLS error, bypassed host, or stream drop */ }
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Notes
//!
//! - Only HTTP-based services are affected. Transport-less services (`fs`,
//!   `memory`) and services with their own non-HTTP transport (`ftp`, `sftp`)
//!   ignore the proxy; layering is harmless but has no effect there.
//! - Requests that do not use the operator's `HttpTransporter` bypass this
//!   layer. In OpenDAL 0.59, that includes `S3::detect_region` and S3 STS
//!   assume-role credential exchange when `role_arn` is configured (both use
//!   the process-wide default `HttpTransporter`), as well as Hugging Face
//!   (`hf`) uploads and downloads in the default `xet` mode (which use the XET
//!   client's own HTTP stack; setting `download_mode("http")` or a non-empty
//!   `HF_HUB_DISABLE_XET` routes downloads through the proxy).
//! - The layer *replaces* the HTTP transport rather than wrapping it — a proxy
//!   decides how connections are made, so there is nothing to forward to.
//!   Layers that wrap the HTTP transport — including metrics layers,
//!   `ConcurrentLimitLayer`, `TracingLayer`, and `HotpathLayer` — must be
//!   applied *after* [`ProxyLayer`], or it will overwrite their transport
//!   wrapper. Layers that only sit above the transport (`RetryLayer`,
//!   `LoggingLayer`) are unaffected.

// We deliberately return `opendal_core::Result` to stay consistent with
// OpenDAL's own API surface; its `Error` is a large enum, which trips this lint.
#![allow(clippy::result_large_err)]

mod error;
mod transport;

use std::time::Duration;

use opendal_core::raw::Layer;
use opendal_core::raw::Servicer;
use opendal_core::Error;
use opendal_core::ErrorKind;
use opendal_core::HttpTransporter;
use opendal_core::OperationContext;
use opendal_core::Result;
use opendal_http_transport_reqwest::ReqwestTransport;

pub use crate::error::proxy_error;
pub use crate::error::ProxyError;
pub use crate::error::ProxyErrorKind;
use crate::error::ProxySchemeKind;
use crate::transport::ProxyTransport;

/// The proxy protocol, used to derive a URL scheme from a bare `host:port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Http,
    Https,
    Socks5,
}

/// Configuration for the proxy that OpenDAL traffic should be routed through.
///
/// Pick a constructor per protocol — [`http`](Self::http),
/// [`https`](Self::https), [`socks5`](Self::socks5) — or parse a URL with
/// [`from_url`](Self::from_url).
#[derive(Clone)]
pub struct ProxyConfig {
    /// Protocol used to build the URL when `address` carries no scheme.
    protocol: Protocol,
    /// Proxy endpoint: either `host:port` or a full URL. A URL is passed to
    /// reqwest verbatim, so its scheme wins over `protocol`.
    address: String,
    /// Optional username/password authentication for the proxy.
    auth: Option<(String, String)>,
    /// Optional comma-separated `no_proxy` exclusion list.
    no_proxy: Option<String>,
    /// SOCKS5 only: `true` -> `socks5h` (proxy-side DNS), `false` -> `socks5`.
    remote_dns: bool,
    /// Timeout for establishing the connection to the proxy.
    connect_timeout: Option<Duration>,
    /// Overall per-request timeout.
    timeout: Option<Duration>,
}

impl ProxyConfig {
    fn new(protocol: Protocol, address: impl Into<String>) -> Self {
        Self {
            protocol,
            address: address.into(),
            auth: None,
            no_proxy: None,
            remote_dns: true,
            connect_timeout: None,
            timeout: None,
        }
    }

    /// Route through a SOCKS5 proxy at `address` (e.g. `"127.0.0.1:1080"`).
    ///
    /// DNS is resolved on the proxy side by default (`socks5h`); see
    /// [`remote_dns`](Self::remote_dns).
    pub fn socks5(address: impl Into<String>) -> Self {
        Self::new(Protocol::Socks5, address)
    }

    /// Route through an HTTP proxy at `address` (e.g. `"127.0.0.1:8080"`).
    pub fn http(address: impl Into<String>) -> Self {
        Self::new(Protocol::Http, address)
    }

    /// Route through an HTTP proxy reached over TLS (an `https://` proxy).
    ///
    /// This is about the hop to the proxy itself, not the destination; an
    /// [`http`](Self::http) proxy still serves HTTPS destinations via CONNECT.
    pub fn https(address: impl Into<String>) -> Self {
        Self::new(Protocol::Https, address)
    }

    /// Parse a full proxy URL, e.g. from configuration or `ALL_PROXY`.
    ///
    /// Supported schemes are `http`, `https`, `socks5` and `socks5h`.
    /// Credentials may be embedded as userinfo
    /// (`socks5h://user:secret@127.0.0.1:1080`); [`with_auth`](Self::with_auth)
    /// overrides them.
    pub fn from_url(url: impl Into<String>) -> Result<Self> {
        let url = url.into();
        // Deliberately vague: the URL may carry credentials, so it must never
        // reach an error message or log.
        let scheme = url
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::ConfigInvalid,
                    "proxy url must include a scheme, e.g. socks5h://host:port",
                )
            })?;

        let scheme_lower = scheme.to_ascii_lowercase();
        let (protocol, remote_dns) = match scheme_lower.as_str() {
            "http" => (Protocol::Http, true),
            "https" => (Protocol::Https, true),
            "socks5" => (Protocol::Socks5, false),
            "socks5h" => (Protocol::Socks5, true),
            "socks" => {
                return Err(Error::new(
                    ErrorKind::ConfigInvalid,
                    "unsupported proxy scheme \"socks\", use socks5 or socks5h (recommended)",
                )
                .with_context("scheme", scheme.to_string()));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::ConfigInvalid,
                    "unsupported proxy scheme, expected http, https, socks5 or socks5h",
                )
                .with_context("scheme", scheme.to_string()));
            }
        };

        Ok(Self {
            protocol,
            address: url,
            auth: None,
            no_proxy: None,
            remote_dns,
            connect_timeout: None,
            timeout: None,
        })
    }

    /// Set username/password authentication for the proxy.
    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.auth = Some((username.into(), password.into()));
        self
    }

    /// Exclude matching hosts from being routed through this proxy.
    ///
    /// Uses `reqwest::NoProxy` rules: a comma-separated list of domains (with
    /// or without a leading `.`, matching both the domain and its subdomains,
    /// case-insensitive), IPv4/IPv6 addresses, CIDR ranges (e.g.
    /// `192.168.1.0/24`, `2001::/17`), or `*` for all domain hostnames.
    ///
    /// Notes on matching behavior:
    /// - `*` only matches domain names, not IP literals; to exclude all IP
    ///   literals as well, include `0.0.0.0/0, ::/0`.
    /// - IP and CIDR rules only match literal IP addresses in the URL; hostnames
    ///   are not resolved before matching.
    /// - Port numbers (`example.com:8080`), glob patterns (`*.example.com`,
    ///   `192.168.*`), bracketed IPv6 entries (`[::1]`), and Windows `<local>`
    ///   are not supported.
    /// - Passing an empty string clears any previously configured list.
    /// - Environment variables (`NO_PROXY` / `no_proxy`) are never read
    ///   automatically.
    pub fn no_proxy(mut self, list: impl Into<String>) -> Self {
        let list = list.into();
        self.no_proxy = (!list.is_empty()).then_some(list);
        self
    }

    /// Choose where DNS resolution happens. SOCKS5 only.
    ///
    /// `true` (default) uses `socks5h`: the proxy resolves hostnames.
    /// `false` uses `socks5`: the client resolves and sends an IP to the proxy.
    ///
    /// This has no effect on HTTP proxies, which always resolve the
    /// destination themselves, nor when the address is a full URL, whose
    /// scheme already states the choice.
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

    /// The URL scheme implied by the protocol and DNS mode.
    fn scheme(&self) -> &'static str {
        match self.protocol {
            Protocol::Http => "http",
            Protocol::Https => "https",
            Protocol::Socks5 if self.remote_dns => "socks5h",
            Protocol::Socks5 => "socks5",
        }
    }

    /// The fully-qualified proxy URL that will be handed to reqwest.
    fn proxy_url(&self) -> String {
        if self.address.contains("://") {
            self.address.clone()
        } else {
            format!("{}://{}", self.scheme(), self.address)
        }
    }

    /// The address with any userinfo removed, safe to log.
    fn redacted_address(&self) -> String {
        let (prefix, rest) = match self.address.split_once("://") {
            Some((scheme, rest)) => (format!("{scheme}://"), rest),
            None => (String::new(), self.address.as_str()),
        };

        match rest.rsplit_once('@') {
            Some((_, host)) => format!("{prefix}<redacted>@{host}"),
            None => format!("{prefix}{rest}"),
        }
    }

    /// Validate the proxy URL and return the parsed `reqwest::Url` (with auth
    /// and default SOCKS5 port applied, matching `reqwest::Proxy`) plus its
    /// [`ProxySchemeKind`].
    ///
    /// Also verifies that `hyper-util`'s `Matcher` (the exact matcher used by
    /// `reqwest`) accepts the normalized URL for both `http` and `https`
    /// targets, preventing malformed or unsupported proxy URLs from silently
    /// falling back to direct connections.
    fn validated_proxy_url(&self) -> Result<(reqwest::Url, ProxySchemeKind)> {
        let raw = self.proxy_url();
        let scheme = raw
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .ok_or_else(|| {
                Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                    .with_context("address", self.redacted_address())
            })?;

        let scheme_lower = scheme.to_ascii_lowercase();
        let scheme_kind = match scheme_lower.as_str() {
            "http" => ProxySchemeKind::PlainHttp,
            "https" => ProxySchemeKind::Https,
            "socks5" | "socks5h" => ProxySchemeKind::Socks,
            "socks" => {
                return Err(Error::new(
                    ErrorKind::ConfigInvalid,
                    "unsupported proxy scheme \"socks\", use socks5 or socks5h (recommended)",
                )
                .with_context("scheme", scheme.to_string()));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::ConfigInvalid,
                    "unsupported proxy scheme, expected http, https, socks5 or socks5h",
                )
                .with_context("scheme", scheme.to_string()));
            }
        };

        let mut parsed = reqwest::Url::parse(&raw).map_err(|err| {
            Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                .with_context("address", self.redacted_address())
                .set_source(err)
        })?;

        if parsed.host_str().is_none() {
            return Err(
                Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                    .with_context("address", self.redacted_address()),
            );
        }

        if matches!(parsed.scheme(), "socks5" | "socks5h") && parsed.port().is_none() {
            let _ = parsed.set_port(Some(1080));
        }

        if let Some((username, password)) = &self.auth {
            let username = escape_percent(username);
            let password = escape_percent(password);
            if parsed.set_username(&username).is_err()
                || parsed.set_password(Some(&password)).is_err()
            {
                return Err(
                    Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                        .with_context("address", self.redacted_address()),
                );
            }
        }

        // Verify with the exact `hyper-util` matcher that `reqwest::Proxy` uses:
        // if `hyper-util` cannot parse the URL as an `http::Uri` (e.g. non-ASCII
        // SOCKS5 host or invalid characters), `reqwest` would silently send
        // traffic direct instead of failing.
        let check_matcher = hyper_util::client::proxy::matcher::Matcher::builder()
            .all(parsed.as_str())
            .build();
        let intercepts_http = check_matcher
            .intercept(&http::Uri::from_static("http://example.com"))
            .is_some();
        let intercepts_https = check_matcher
            .intercept(&http::Uri::from_static("https://example.com"))
            .is_some();
        if !intercepts_http || !intercepts_https {
            return Err(
                Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                    .with_context("address", self.redacted_address()),
            );
        }

        Ok((parsed, scheme_kind))
    }

    /// Build the [`reqwest::Proxy`] described by this config.
    fn proxy(&self) -> Result<(reqwest::Proxy, ProxySchemeKind)> {
        let (_, scheme_kind) = self.validated_proxy_url()?;
        let mut proxy = reqwest::Proxy::all(self.proxy_url()).map_err(|err| {
            Error::new(ErrorKind::ConfigInvalid, "invalid proxy address")
                .with_context("address", self.redacted_address())
                .set_source(err)
        })?;
        if let Some((username, password)) = &self.auth {
            let username = escape_percent(username);
            let password = escape_percent(password);
            proxy = proxy.basic_auth(&username, &password);
        }
        if let Some(no_proxy) = &self.no_proxy {
            proxy = proxy.no_proxy(reqwest::NoProxy::from_string(no_proxy));
        }
        Ok((proxy, scheme_kind))
    }

    /// Apply this proxy (and any timeouts) onto an existing [`reqwest::ClientBuilder`].
    ///
    /// Replaces any proxy previously configured on `builder` (and disables
    /// automatic system/environment proxies) so traffic follows this config,
    /// except when `builder` is explicitly configured with a local transport
    /// (`unix_socket` on Unix or `windows_named_pipe` on Windows), which
    /// `reqwest` routes to directly without using any proxy. If you are
    /// building an OpenDAL transport or layer and want [`proxy_error`]
    /// classification preserved, prefer
    /// [`build_layer_with`](Self::build_layer_with) or
    /// [`build_transport_with`](Self::build_transport_with).
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        let (proxy, _) = self.proxy()?;
        let mut builder = builder.no_proxy().proxy(proxy);
        if let Some(timeout) = self.connect_timeout {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        Ok(builder)
    }

    /// Build a [`reqwest::Client`] that dials through this proxy.
    pub fn build_client(&self) -> Result<reqwest::Client> {
        self.build_client_with(reqwest::Client::builder())
            .map(|(client, _)| client)
    }

    fn build_client_with(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> Result<(reqwest::Client, ProxySchemeKind)> {
        let (proxy, scheme_kind) = self.proxy()?;
        let mut builder = builder.no_proxy().proxy(proxy);
        if let Some(timeout) = self.connect_timeout {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        let client = builder.build().map_err(|err| {
            Error::new(ErrorKind::Unexpected, "failed to build proxy http client").set_source(err)
        })?;
        Ok((client, scheme_kind))
    }

    /// Build the [`HttpTransporter`] described by this config on top of a
    /// custom [`reqwest::ClientBuilder`] (for custom root certificates,
    /// connection pool tuning, etc.), preserving [`proxy_error`] tagging.
    ///
    /// Any proxy previously configured on `builder` is replaced by this config.
    pub fn build_transport_with(&self, builder: reqwest::ClientBuilder) -> Result<HttpTransporter> {
        let (client, scheme_kind) = self.build_client_with(builder)?;
        Ok(HttpTransporter::new(ProxyTransport::new(
            client,
            self.no_proxy.as_deref(),
            scheme_kind,
        )))
    }

    /// Build the [`HttpTransporter`] described by this config.
    ///
    /// Use this to install the proxy on an
    /// [`OperationContext`] directly; [`build_layer`](Self::build_layer) is the
    /// more convenient path.
    pub fn build_transport(&self) -> Result<HttpTransporter> {
        self.build_transport_with(reqwest::Client::builder())
    }

    /// Build the [`ProxyLayer`] described by this config on top of a custom
    /// [`reqwest::ClientBuilder`] (for custom root certificates, connection
    /// pool tuning, etc.), preserving [`proxy_error`] tagging.
    ///
    /// Any proxy previously configured on `builder` is replaced by this config.
    pub fn build_layer_with(&self, builder: reqwest::ClientBuilder) -> Result<ProxyLayer> {
        Ok(ProxyLayer::new(self.build_transport_with(builder)?))
    }

    /// Build the [`ProxyLayer`] described by this config.
    ///
    /// Fails if the proxy address is malformed or the HTTP client cannot be
    /// built, so applying the returned layer is infallible.
    pub fn build_layer(&self) -> Result<ProxyLayer> {
        self.build_layer_with(reqwest::Client::builder())
    }
}

/// Escape literal `%` so `reqwest::Proxy::basic_auth` (which stores
/// credentials in a `url::Url` and percent-decodes them on the wire)
/// transmits `%XX` sequences verbatim rather than decoding them.
fn escape_percent(value: &str) -> String {
    value.replace('%', "%25")
}

/// Redacts the proxy credentials so they never leak into logs.
impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("scheme", &self.scheme())
            .field("address", &self.redacted_address())
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .field("no_proxy", &self.no_proxy)
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// An OpenDAL [`Layer`] that routes the operator's HTTP traffic through a
/// proxy, or explicitly forces direct connections via [`ProxyLayer::direct`].
///
/// Build a proxying layer via [`ProxyConfig::build_layer`] or
/// [`ProxyConfig::build_layer_with`].
#[derive(Clone, Debug)]
pub struct ProxyLayer {
    transport: HttpTransporter,
}

impl ProxyLayer {
    /// Wrap an already-built proxy [`HttpTransporter`] as a layer.
    ///
    /// Most callers want [`ProxyConfig::build_layer`],
    /// [`ProxyConfig::build_layer_with`], or [`ProxyLayer::direct`] instead.
    pub fn new(transport: HttpTransporter) -> Self {
        Self { transport }
    }

    /// Build a layer that explicitly bypasses all proxies, ignoring system
    /// proxy settings and environment variables (`HTTP_PROXY`, `HTTPS_PROXY`,
    /// `ALL_PROXY`, `NO_PROXY`).
    ///
    /// Aside from disabling proxies, the underlying `reqwest::Client` uses the
    /// same defaults as OpenDAL's default `ReqwestTransport`.
    pub fn direct() -> Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|err| {
                Error::new(ErrorKind::Unexpected, "failed to build direct http client")
                    .set_source(err)
            })?;
        Ok(Self::new(HttpTransporter::new(ReqwestTransport::new(
            client,
        ))))
    }
}

impl Layer for ProxyLayer {
    // Only the transport is touched; the operation stack passes through
    // untouched, and the context's executor is preserved.
    fn apply_context(&self, _srv: Servicer, inner: OperationContext) -> OperationContext {
        inner.with_http_transport(self.transport.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_defaults_to_remote_dns() {
        assert_eq!(
            ProxyConfig::socks5("127.0.0.1:1080").proxy_url(),
            "socks5h://127.0.0.1:1080"
        );
    }

    #[test]
    fn socks5_local_dns_uses_socks5_scheme() {
        let cfg = ProxyConfig::socks5("127.0.0.1:1080").remote_dns(false);
        assert_eq!(cfg.proxy_url(), "socks5://127.0.0.1:1080");
    }

    #[test]
    fn http_and_https_schemes() {
        assert_eq!(
            ProxyConfig::http("127.0.0.1:8080").proxy_url(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            ProxyConfig::https("127.0.0.1:8443").proxy_url(),
            "https://127.0.0.1:8443"
        );
    }

    #[test]
    fn remote_dns_does_not_affect_http() {
        let cfg = ProxyConfig::http("127.0.0.1:8080").remote_dns(false);
        assert_eq!(cfg.proxy_url(), "http://127.0.0.1:8080");
    }

    #[test]
    fn explicit_scheme_is_preserved() {
        // A full URL wins over the remote_dns flag.
        let cfg = ProxyConfig::socks5("socks5://proxy.internal:1080").remote_dns(true);
        assert_eq!(cfg.proxy_url(), "socks5://proxy.internal:1080");
    }

    #[test]
    fn from_url_accepts_supported_schemes() {
        for url in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "socks5://127.0.0.1:1080",
            "socks5h://127.0.0.1:1080",
            "HTTP://127.0.0.1:8080",
            "Https://127.0.0.1:8443",
            "SOCKS5://127.0.0.1:1080",
            "Socks5H://127.0.0.1:1080",
        ] {
            let cfg = ProxyConfig::from_url(url).unwrap();
            assert_eq!(cfg.proxy_url(), url);
            assert!(cfg.build_layer().is_ok(), "failed to build layer for {url}");
        }
    }

    #[test]
    fn uppercase_scheme_in_protocol_constructors_is_accepted() {
        assert!(ProxyConfig::http("HTTP://127.0.0.1:8080")
            .build_layer()
            .is_ok());
        assert!(ProxyConfig::socks5("SOCKS5H://127.0.0.1:1080")
            .build_layer()
            .is_ok());
        let err = ProxyConfig::from_url("SOCKS://127.0.0.1:1080").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
        assert!(format!("{err}").contains("socks5h"));
    }

    #[test]
    fn from_url_rejects_unsupported_scheme() {
        let err = ProxyConfig::from_url("ftp://127.0.0.1:21").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
    }

    #[test]
    fn from_url_requires_a_scheme() {
        let err = ProxyConfig::from_url("127.0.0.1:1080").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
    }

    #[test]
    fn builds_layer_with_auth_and_timeouts() {
        let layer = ProxyConfig::socks5("127.0.0.1:1080")
            .with_auth("user", "secret")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build_layer();
        assert!(layer.is_ok());
    }

    #[test]
    fn rejects_malformed_address() {
        // Spaces are not valid in a URL authority, so proxy construction fails.
        let err = ProxyConfig::http("bad address with spaces").build_layer();
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().kind(), ErrorKind::ConfigInvalid);
    }

    #[test]
    fn debug_redacts_credentials() {
        let cfg = ProxyConfig::socks5("127.0.0.1:1080").with_auth("user", "topsecret");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("topsecret"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn debug_redacts_credentials_embedded_in_url() {
        let cfg = ProxyConfig::from_url("socks5h://user:topsecret@127.0.0.1:1080").unwrap();
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("topsecret"));
        assert!(rendered.contains("socks5h://<redacted>@127.0.0.1:1080"));
    }

    /// A malformed URL must not echo its credentials into the error.
    #[test]
    fn errors_do_not_leak_credentials() {
        let err = ProxyConfig::from_url("http://user:topsecret@bad host:8080")
            .unwrap()
            .build_layer()
            .unwrap_err();
        assert!(!format!("{err:?}").contains("topsecret"));
    }
}
