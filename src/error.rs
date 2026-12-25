use std::error::Error as StdError;
use std::fmt;

use opendal_core::Error;

/// Distinguishes proxy transport protocols for connect-phase error analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProxySchemeKind {
    /// Plaintext `http://` proxy (never speaks TLS on the client-to-proxy hop).
    PlainHttp,
    /// TLS-wrapped `https://` proxy (speaks TLS on the client-to-proxy hop).
    Https,
    /// `socks5://` or `socks5h://` proxy.
    Socks,
}

impl ProxySchemeKind {
    pub(crate) fn is_http_proxy(self) -> bool {
        matches!(self, Self::PlainHttp | Self::Https)
    }
}

/// Classification of a proxy-related failure attached to an [`opendal_core::Error`].
///
/// Use [`proxy_error`] to inspect whether an OpenDAL operation failed because
/// of the configured proxy. Classification is best-effort based on upstream
/// transport errors: when a failure cannot be attributed to the proxy (for
/// example origin errors, origin TLS errors, mid-stream disconnects, bypassed
/// hosts, or unrecognized upstream messages), no `ProxyError` is attached and
/// the original OpenDAL error is preserved unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyErrorKind {
    /// Failed to establish a connection to the proxy itself (connection
    /// refused, proxy DNS failure, OS TCP timeout to the proxy, or TLS
    /// handshake failure talking to an `https://` proxy).
    Unreachable,
    /// Timed out while establishing a connection through the proxy.
    ///
    /// Because `reqwest`'s connect timeout spans dialing the proxy, the proxy
    /// handshake, and the origin TLS handshake, it cannot distinguish which
    /// side stalled.
    TimedOut,
    /// The proxy requires authentication or rejected the supplied credentials
    /// (HTTP 407 or SOCKS5 authentication failure).
    ///
    /// OpenDAL errors with this kind are marked permanent (`!is_temporary()`)
    /// so retry layers do not replay invalid credentials.
    AuthFailed,
    /// Connected to the proxy, but the proxy did not establish the connection
    /// to the destination (for example a non-200/407 HTTP `CONNECT` response, a
    /// SOCKS5 command failure, a malformed response, or an immediate
    /// disconnect — including pointing at a non-proxy service on that port).
    Rejected,
}

impl ProxyErrorKind {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Unreachable => "proxy unreachable",
            Self::TimedOut => "proxy connection timed out",
            Self::AuthFailed => "proxy authentication failed",
            Self::Rejected => "proxy rejected connection",
        }
    }
}

impl fmt::Display for ProxyErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// Typed source error attached to an [`opendal_core::Error`] when a request
/// fails due to the configured proxy.
///
/// Retrieve it from an OpenDAL error via [`proxy_error`]. Its [`fmt::Display`]
/// and [`fmt::Debug`] output never include proxy credentials, and
/// [`StdError::source`] preserves the underlying error chain.
#[derive(Debug)]
pub struct ProxyError {
    kind: ProxyErrorKind,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl ProxyError {
    pub(crate) fn new(
        kind: ProxyErrorKind,
        source: Option<Box<dyn StdError + Send + Sync>>,
    ) -> Self {
        Self { kind, source }
    }

    /// Return the specific category of proxy failure.
    pub fn kind(&self) -> ProxyErrorKind {
        self.kind
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.message())
    }
}

impl StdError for ProxyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source.as_deref().map(|err| err as _)
    }
}

/// Inspect an [`opendal_core::Error`] and return the attached [`ProxyError`],
/// if the failure was caused by the configured proxy.
///
/// Walks the [`std::error::Error::source`] chain, so it works even if an
/// OpenDAL service or layer wraps the transport error. Returns `None` for
/// non-proxy failures (origin errors, origin TLS errors, mid-transfer
/// disconnects, and hosts bypassed via `no_proxy`).
pub fn proxy_error(err: &Error) -> Option<&ProxyError> {
    let mut cur: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = cur {
        if let Some(proxy_err) = source.downcast_ref::<ProxyError>() {
            return Some(proxy_err);
        }
        cur = source.source();
    }
    None
}

/// Classify a connect-phase [`reqwest::Error`] for a request known to be routed
/// through the configured proxy.
///
/// `hyper-util` does not re-export `TunnelError` or `SocksError`, so tunnel and
/// SOCKS5 causes are matched by their exact `Display` messages; any
/// unrecognized message returns `None` rather than guessing.
pub(crate) fn classify_reqwest_error(
    req_err: &reqwest::Error,
    proxy_kind: ProxySchemeKind,
    target_is_plaintext_http: bool,
) -> Option<ProxyErrorKind> {
    if !req_err.is_connect() {
        return None;
    }

    let mut cur = req_err.source();
    let mut has_http_connect_error = false;
    while let Some(err) = cur {
        let msg = err.to_string();
        if let Some(rest) = msg.strip_prefix("tunnel error: ") {
            return classify_tunnel_message(rest);
        }
        if let Some(rest) = msg.strip_prefix("SOCKS error: ") {
            return classify_socks_message(rest);
        }
        if is_hyper_http_connect_error(&msg) {
            has_http_connect_error = true;
        }
        cur = err.source();
    }

    // An OS-level TCP or DNS error (`ConnectError` / `DnsError`) while dialing
    // an HTTP/HTTPS proxy for a plaintext `http://` target is unambiguously a
    // failure to reach the proxy (including OS `ETIMEDOUT`), matching
    // `TunnelError::ConnectFailed` and `SocksError::Inner`.
    if proxy_kind.is_http_proxy()
        && target_is_plaintext_http
        && (has_http_connect_error || req_err.is_dns())
    {
        return Some(ProxyErrorKind::Unreachable);
    }

    if req_err.is_timeout() {
        return Some(ProxyErrorKind::TimedOut);
    }

    // An `https://` proxy also performs a TLS handshake on the client-to-proxy
    // hop for plaintext `http://` targets (no `TunnelError` wrapper). A plain
    // `http://` proxy never speaks TLS to the proxy, so any remaining connect
    // error (e.g. origin TLS failure after an `http://` -> `https://` redirect)
    // is NOT a proxy error.
    if proxy_kind == ProxySchemeKind::Https && target_is_plaintext_http {
        return Some(ProxyErrorKind::Unreachable);
    }

    None
}

fn is_hyper_http_connect_error(msg: &str) -> bool {
    matches!(
        msg,
        "tcp connect error"
            | "dns error"
            | "tcp open error"
            | "tcp bind local error"
            | "tcp bind interface error"
            | "tcp set_nonblocking error"
            | "tcp set_mark error"
    )
}

fn classify_tunnel_message(rest: &str) -> Option<ProxyErrorKind> {
    match rest {
        "failed to create underlying connection" => Some(ProxyErrorKind::Unreachable),
        "proxy authorization required" => Some(ProxyErrorKind::AuthFailed),
        "unsuccessful"
        | "unexpected end of file"
        | "proxy response headers too long"
        | "io error establishing tunnel" => Some(ProxyErrorKind::Rejected),
        _ => None,
    }
}

fn classify_socks_message(rest: &str) -> Option<ProxyErrorKind> {
    match rest {
        "failed to create underlying connection" => Some(ProxyErrorKind::Unreachable),
        "credentials not accepted"
        | "server does not support user/pass authentication"
        | "server implements authentication incorrectly" => Some(ProxyErrorKind::AuthFailed),
        "general server failure"
        | "connection not allowed"
        | "network unreachable"
        | "host unreachable"
        | "connection refused"
        | "ttl expired"
        | "command not supported"
        | "address type not supported"
        | "io error during SOCKS handshake"
        | "failed parsing server response"
        | "host address is more than 255 characters" => Some(ProxyErrorKind::Rejected),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn error_types_are_send_and_sync() {
        assert_send_sync::<ProxyError>();
        assert_send_sync::<ProxyErrorKind>();
    }

    #[test]
    fn unrecognized_tunnel_or_socks_messages_are_not_tagged() {
        assert_eq!(classify_tunnel_message("missing destination host"), None);
        assert_eq!(
            classify_tunnel_message("some unknown upstream wording"),
            None
        );
        assert_eq!(
            classify_socks_message("could not resolve to acceptable address type"),
            None
        );
        assert_eq!(
            classify_socks_message("some unknown upstream wording"),
            None
        );
    }

    #[test]
    fn proxy_error_walks_wrapped_opendal_error_chain() {
        let inner = Error::new(opendal_core::ErrorKind::Unexpected, "proxy auth")
            .set_permanent()
            .set_source(ProxyError::new(ProxyErrorKind::AuthFailed, None));
        let outer = Error::new(opendal_core::ErrorKind::Unexpected, "outer").set_source(inner);

        assert_eq!(
            proxy_error(&outer).map(ProxyError::kind),
            Some(ProxyErrorKind::AuthFailed)
        );
    }
}
