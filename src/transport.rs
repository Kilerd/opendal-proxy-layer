use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use http::uri::Scheme;
use http::Request;
use http::Response;
use http::StatusCode;
use http::Uri;
use hyper_util::client::proxy::matcher::Matcher;
use opendal_core::Buffer;
use opendal_core::Error;
use opendal_core::ErrorKind;
use opendal_core::HttpBody;
use opendal_core::HttpRedirect;
use opendal_core::HttpTransport;
use opendal_core::Result;
use opendal_http_transport_reqwest::ReqwestTransport;

use crate::error::classify_reqwest_error;
use crate::error::ProxyError;
use crate::error::ProxyErrorKind;

/// Internal [`HttpTransport`] that wraps [`ReqwestTransport`] and attaches
/// [`ProxyError`] markers when a proxied request fails due to the proxy.
#[derive(Clone)]
pub(crate) struct ProxyTransport {
    inner: ReqwestTransport,
    matcher: Arc<Matcher>,
    is_http_proxy: bool,
}

impl fmt::Debug for ProxyTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyTransport")
            .field("is_http_proxy", &self.is_http_proxy)
            .finish()
    }
}

impl ProxyTransport {
    pub(crate) fn new(
        client: reqwest::Client,
        no_proxy: Option<&str>,
        is_http_proxy: bool,
    ) -> Self {
        // Use a dummy proxy URI so credentials are never held by the matcher;
        // `intercept` only inspects the destination scheme and `no_proxy` rules.
        let matcher = Matcher::builder()
            .all("http://proxy.invalid")
            .no(no_proxy.unwrap_or(""))
            .build();
        Self {
            inner: ReqwestTransport::new(client),
            matcher: Arc::new(matcher),
            is_http_proxy,
        }
    }

    fn effective_uri(req: &Request<Buffer>) -> Uri {
        req.extensions()
            .get::<HttpRedirect>()
            .and_then(|redirect| redirect.uri().original_uri().parse::<Uri>().ok())
            .unwrap_or_else(|| req.uri().clone())
    }
}

impl HttpTransport for ProxyTransport {
    async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
        let effective_uri = Self::effective_uri(&req);
        let is_proxied = self.matcher.intercept(&effective_uri).is_some();
        let target_is_plaintext_http = effective_uri.scheme() == Some(&Scheme::HTTP);

        match self.inner.fetch(req).await {
            Ok(resp) => {
                // Plaintext HTTP requests over an HTTP/HTTPS proxy return HTTP
                // 407 as a regular response rather than a connection error.
                // Over SOCKS5, HTTPS tunnels, or bypassed hosts, 407 can only
                // come from the origin and must be passed through untouched.
                if is_proxied
                    && self.is_http_proxy
                    && target_is_plaintext_http
                    && resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                {
                    return Err(Error::new(
                        ErrorKind::Unexpected,
                        ProxyErrorKind::AuthFailed.message(),
                    )
                    .with_operation("proxy::fetch")
                    .set_permanent()
                    .set_source(ProxyError::new(ProxyErrorKind::AuthFailed, None)));
                }
                Ok(resp)
            }
            Err(err) => {
                if !is_proxied {
                    return Err(err);
                }
                let Some(req_err) = find_reqwest_error(&err) else {
                    return Err(err);
                };
                let Some(kind) =
                    classify_reqwest_error(req_err, self.is_http_proxy, target_is_plaintext_http)
                else {
                    return Err(err);
                };

                let was_temporary = err.is_temporary();
                let mut wrapped = Error::new(err.kind(), kind.message())
                    .with_operation("proxy::fetch")
                    .set_source(ProxyError::new(kind, Some(Box::new(err))));
                wrapped = match kind {
                    ProxyErrorKind::AuthFailed => wrapped.set_permanent(),
                    _ => wrapped.with_temporary(was_temporary),
                };
                Err(wrapped)
            }
        }
    }
}

fn find_reqwest_error(err: &Error) -> Option<&reqwest::Error> {
    let mut cur: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = cur {
        if let Some(req_err) = source.downcast_ref::<reqwest::Error>() {
            return Some(req_err);
        }
        cur = source.source();
    }
    None
}
